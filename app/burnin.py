"""Burn-In / Intermittent Fault Monitor for JackTrace.

Continuously monitors link carrier flaps, speed downshifts, NIC RX CRC deltas,
and ICMP ping loss/jitter over 15-minute to 24-hour runs with timestamped event
markers and streaming CSV export.
"""

from __future__ import annotations

import asyncio
import csv
import io
import os
import random
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Deque, List, Optional, Tuple

from .audit import DATA_DIR, _csv_safe
from .diagnostics import _sync_single_ping, validate_host_target
from .models import BurnInEvent, BurnInSample, BurnInState

MIN_DURATION_MIN = 15
MAX_DURATION_MIN = 1440  # 24 hours
MIN_INTERVAL_SEC = 0.5
MAX_INTERVAL_SEC = 30.0
MAX_RECENT_SAMPLES = 90
MAX_EVENTS = 200
MAX_MEM_SAMPLES = 2400

_CSV_HEADER = [
    "row_type",
    "timestamp_utc",
    "elapsed_s",
    "seq",
    "carrier_up",
    "speed_mbps",
    "rx_crc_total",
    "crc_delta",
    "ping_ms",
    "jitter_ms",
    "ping_ok",
    "event_kind",
    "severity",
    "detail",
]


def _read_sysfs_str(iface: str, leaf: str) -> str:
    try:
        return Path(f"/sys/class/net/{iface}/{leaf}").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _read_sysfs_int(iface: str, leaf: str, default: int = 0) -> int:
    raw = _read_sysfs_str(iface, leaf)
    try:
        val = int(raw)
        return val if val >= 0 else default
    except (TypeError, ValueError):
        return default


def read_nic_burnin_sample(iface: str) -> Tuple[bool, Optional[int], int]:
    """Read (carrier_up, speed_mbps, rx_crc_errors) directly from Linux sysfs."""
    if os.name == "nt":
        return True, 1000, 0
    carrier_raw = _read_sysfs_str(iface, "carrier")
    oper = _read_sysfs_str(iface, "operstate").lower()
    carrier_up = carrier_raw == "1" or oper == "up"
    speed_raw = _read_sysfs_str(iface, "speed")
    speed: Optional[int] = None
    try:
        sp = int(speed_raw)
        if sp > 0:
            speed = sp
    except (TypeError, ValueError):
        speed = None
    crc = _read_sysfs_int(iface, "statistics/rx_crc_errors", 0)
    return carrier_up, speed, crc


class BurnInMonitor:
    def __init__(
        self,
        on_change: Optional[Callable[[], None]] = None,
        csv_path: Optional[Path] = None,
    ) -> None:
        self._on_change = on_change or (lambda: None)
        self._csv_path: Path = Path(csv_path) if csv_path is not None else (DATA_DIR / "burnin_latest.csv")
        self._lock = threading.Lock()
        self._csv_lock = threading.Lock()
        self._task: Optional[asyncio.Task] = None

        self.state = BurnInState()
        self._samples_ring: Deque[BurnInSample] = deque(maxlen=MAX_MEM_SAMPLES)
        self._events_ring: Deque[BurnInEvent] = deque(maxlen=MAX_EVENTS)
        self._rtt_window: Deque[float] = deque(maxlen=30)
        self._rtt_sum: float = 0.0
        self._rtt_count: int = 0
        self._prev_carrier: Optional[bool] = None
        self._prev_speed: Optional[int] = None
        self._prev_crc: Optional[int] = None
        self._down_samples: int = 0
        self._speed_downshifts: int = 0
        self._start_mono: float = 0.0
        self._duration_sec: int = 3600
        self._demo_crc_acc: int = 0

    def _init_csv_file(self) -> None:
        with self._csv_lock:
            try:
                self._csv_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self._csv_path, "w", encoding="utf-8", newline="") as fh:
                    writer = csv.writer(fh, lineterminator="\n")
                    writer.writerow(_CSV_HEADER)
            except OSError:
                pass

    def _append_csv_rows(self, rows: List[List[object]]) -> None:
        if not rows:
            return
        with self._csv_lock:
            try:
                self._csv_path.parent.mkdir(parents=True, exist_ok=True)
                write_hdr = not self._csv_path.is_file() or self._csv_path.stat().st_size == 0
                with open(self._csv_path, "a", encoding="utf-8", newline="") as fh:
                    writer = csv.writer(fh, lineterminator="\n")
                    if write_hdr:
                        writer.writerow(_CSV_HEADER)
                    for row in rows:
                        writer.writerow([_csv_safe(v) for v in row])
            except OSError:
                pass

    def _record_event_locked(
        self,
        kind: str,
        severity: str,
        detail: str,
        elapsed_s: int,
        csv_rows: Optional[List[List[object]]] = None,
    ) -> BurnInEvent:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        ev = BurnInEvent(
            ts=ts,
            elapsed_s=max(0, int(elapsed_s)),
            kind=kind,
            severity=severity,
            detail=detail[:180],
        )
        self._events_ring.append(ev)
        row: List[object] = ["EVENT", ts, ev.elapsed_s, "", "", "", "", "", "", "", "", ev.kind, ev.severity, ev.detail]
        if csv_rows is not None:
            csv_rows.append(row)
        return ev

    def _compute_verdict_locked(self) -> str:
        if self.state.running:
            return "RUNNING"
        if self.state.samples_total == 0:
            return "IDLE"
        if (
            self.state.link_flaps > 0
            or self._speed_downshifts > 0
            or self._down_samples > 0
            or self.state.crc_delta_total >= 5
            or self.state.loss_percent >= 2.0
        ):
            return "FAIL"
        if self.state.crc_delta_total > 0 or self.state.loss_percent > 0.0 or (self.state.jitter_ms or 0.0) >= 20.0:
            return "WARN"
        return "PASS"

    def record_tick(
        self,
        carrier_up: bool,
        speed_mbps: Optional[int],
        rx_crc_total: int,
        ping_ms: Optional[float],
        elapsed_s: Optional[int] = None,
    ) -> BurnInSample:
        """Process one telemetry tick synchronously (used by background loop & unit tests)."""
        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        pending_csv: List[List[object]] = []
        with self._lock:
            el = (
                int(elapsed_s)
                if elapsed_s is not None
                else max(0, int(time.monotonic() - self._start_mono))
                if self._start_mono > 0
                else self.state.samples_total
            )
            seq = self.state.samples_total + 1

            # Detect link flaps
            if self._prev_carrier is not None and carrier_up != self._prev_carrier:
                if not carrier_up:
                    self.state.link_flaps += 1
                    self._record_event_locked(
                        "LINK_DOWN",
                        "FAIL",
                        f"Link carrier lost on {self.state.iface} (flap #{self.state.link_flaps})",
                        el,
                        pending_csv,
                    )
                else:
                    self._record_event_locked(
                        "LINK_UP",
                        "WARN",
                        f"Link carrier restored on {self.state.iface} ({speed_mbps or '?'} Mbps)",
                        el,
                        pending_csv,
                    )
            self._prev_carrier = carrier_up

            if not carrier_up:
                self._down_samples += 1

            # Detect speed changes while link is up
            if carrier_up and speed_mbps is not None:
                if self._prev_speed is not None and speed_mbps != self._prev_speed:
                    is_downshift = speed_mbps < self._prev_speed
                    if is_downshift:
                        self._speed_downshifts += 1
                    sev = "FAIL" if is_downshift else "INFO"
                    self._record_event_locked(
                        "SPEED_CHANGE",
                        sev,
                        f"Link speed changed {self._prev_speed}M -> {speed_mbps}M",
                        el,
                        pending_csv,
                    )
                self._prev_speed = speed_mbps

            # Detect CRC delta
            crc_delta = 0
            if self._prev_crc is not None and rx_crc_total >= self._prev_crc:
                crc_delta = rx_crc_total - self._prev_crc
            self._prev_crc = rx_crc_total
            if crc_delta > 0:
                self.state.crc_delta_total += crc_delta
                self._record_event_locked(
                    "CRC_SPIKE",
                    "FAIL" if crc_delta >= 3 else "WARN",
                    f"RX CRC errors +{crc_delta} (session total {self.state.crc_delta_total})",
                    el,
                    pending_csv,
                )

            # Ping stats & jitter
            ping_ok = ping_ms is not None
            cur_jitter: Optional[float] = self.state.jitter_ms
            if self.state.target and self.state.target != "—":
                self.state.ping_sent += 1
                if ping_ms is not None:
                    self._rtt_sum += ping_ms
                    self._rtt_count += 1
                    self.state.avg_rtt_ms = round(self._rtt_sum / self._rtt_count, 2)
                    if self.state.max_rtt_ms is None or ping_ms > self.state.max_rtt_ms:
                        self.state.max_rtt_ms = round(ping_ms, 2)

                    prev_baseline = (
                        sum(self._rtt_window) / len(self._rtt_window)
                        if len(self._rtt_window) >= 3
                        else None
                    )
                    self._rtt_window.append(ping_ms)
                    if len(self._rtt_window) >= 2:
                        diffs = [
                            abs(self._rtt_window[i] - self._rtt_window[i - 1])
                            for i in range(1, len(self._rtt_window))
                        ]
                        cur_jitter = round(sum(diffs) / len(diffs), 2)
                        self.state.jitter_ms = cur_jitter
                    if prev_baseline is not None and ping_ms > max(50.0, prev_baseline * 3.0 + 15.0):
                        self._record_event_locked(
                            "JITTER_SPIKE",
                            "WARN",
                            f"Latency spike {ping_ms:.1f}ms vs {prev_baseline:.1f}ms baseline",
                            el,
                            pending_csv,
                        )
                else:
                    self.state.ping_lost += 1
                    if carrier_up:
                        self._record_event_locked(
                            "PING_LOSS",
                            "WARN",
                            f"Ping timeout to {self.state.target} (seq #{seq})",
                            el,
                            pending_csv,
                        )
                self.state.loss_percent = round(
                    (self.state.ping_lost / max(1, self.state.ping_sent)) * 100.0, 2
                )

            sample = BurnInSample(
                seq=seq,
                ts=now_ts.split(" ", 1)[-1],
                elapsed_s=el,
                carrier_up=carrier_up,
                speed_mbps=speed_mbps,
                rx_crc_total=rx_crc_total,
                crc_delta=crc_delta,
                ping_ms=round(ping_ms, 2) if ping_ms is not None else None,
                jitter_ms=cur_jitter,
                ping_ok=ping_ok,
            )
            self._samples_ring.append(sample)
            self.state.samples_total = seq
            self.state.elapsed_s = el
            self.state.remaining_s = max(0, self._duration_sec - el) if self.state.running else 0
            self.state.verdict = self._compute_verdict_locked()

            pending_csv.append(
                [
                    "SAMPLE",
                    now_ts,
                    el,
                    seq,
                    "1" if carrier_up else "0",
                    speed_mbps if speed_mbps is not None else "",
                    rx_crc_total,
                    crc_delta,
                    sample.ping_ms if sample.ping_ms is not None else "",
                    cur_jitter if cur_jitter is not None else "",
                    "1" if ping_ok else "0",
                    "",
                    "",
                    "",
                ]
            )
        self._append_csv_rows(pending_csv)
        return sample

    async def start(
        self,
        iface: str,
        target: str,
        duration_min: int = 60,
        interval_sec: float = 2.0,
        demo_mode: bool = False,
        demo_scenario: str = "healthy_1g",
    ) -> BurnInState:
        clean_target = validate_host_target(target) if target and target != "—" else "—"
        dur_min = max(MIN_DURATION_MIN, min(int(duration_min), MAX_DURATION_MIN))
        iv = max(MIN_INTERVAL_SEC, min(float(interval_sec), MAX_INTERVAL_SEC))

        self.stop(notify=False, record_stop=False)
        self._init_csv_file()

        start_rows: List[List[object]] = []
        started_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with self._lock:
            self._samples_ring.clear()
            self._events_ring.clear()
            self._rtt_window.clear()
            self._rtt_sum = 0.0
            self._rtt_count = 0
            self._prev_carrier = None
            self._prev_speed = None
            self._prev_crc = None
            self._down_samples = 0
            self._speed_downshifts = 0
            self._demo_crc_acc = 0
            self._start_mono = time.monotonic()
            self._duration_sec = dur_min * 60

            self.state = BurnInState(
                running=True,
                iface=iface,
                target=clean_target,
                duration_min=dur_min,
                interval_sec=iv,
                started_at=started_str,
                ended_at=None,
                elapsed_s=0,
                remaining_s=self._duration_sec,
                verdict="RUNNING",
            )
            self._record_event_locked(
                "START",
                "INFO",
                f"Burn-In started ({dur_min}m, {iv:g}s tick) on {iface} -> {clean_target}",
                0,
                start_rows,
            )
        await asyncio.to_thread(self._append_csv_rows, start_rows)

        self._on_change()

        async def _loop() -> None:
            my_task = asyncio.current_task()
            tick_idx = 0
            try:
                while self.state.running and self._task is my_task:
                    tick_idx += 1
                    t0 = time.monotonic()
                    el = int(t0 - self._start_mono)
                    if el >= self._duration_sec:
                        done_rows: List[List[object]] = []
                        with self._lock:
                            self.state.running = False
                            self.state.remaining_s = 0
                            self.state.ended_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                            self._record_event_locked("COMPLETE", "INFO", "Burn-In duration completed", el, done_rows)
                            self.state.verdict = self._compute_verdict_locked()
                        await asyncio.to_thread(self._append_csv_rows, done_rows)
                        self._on_change()
                        break

                    if demo_mode:
                        if demo_scenario == "unpatched_dead":
                            carrier_up, speed, crc, rtt = False, None, 0, None
                        elif demo_scenario == "pair_fault_100m":
                            # Periodic intermittent fault simulation in fault demo scenario
                            carrier_up = (tick_idx % 18) != 0
                            speed = 100 if carrier_up else None
                            if tick_idx % 7 == 0:
                                self._demo_crc_acc += random.randint(1, 3)
                            crc = self._demo_crc_acc
                            if not carrier_up or (tick_idx % 11 == 0):
                                rtt = None
                            elif tick_idx % 9 == 0:
                                rtt = round(random.uniform(55.0, 92.0), 2)
                            else:
                                rtt = round(random.uniform(0.8, 2.4), 2)
                        else:
                            carrier_up = True
                            speed = 1000
                            crc = self._demo_crc_acc
                            rtt = round(random.uniform(0.55, 1.45), 2)
                    else:
                        carrier_up, speed, crc = await asyncio.to_thread(read_nic_burnin_sample, iface)
                        if carrier_up and clean_target != "—":
                            rtt = await asyncio.to_thread(
                                _sync_single_ping, clean_target, iface, min(1.0, iv * 0.8)
                            )
                        else:
                            rtt = None

                    if not self.state.running or self._task is not my_task:
                        break
                    await asyncio.to_thread(self.record_tick, carrier_up, speed, crc, rtt, el)
                    self._on_change()

                    wait_s = max(0.05, iv - (time.monotonic() - t0))
                    await asyncio.sleep(wait_s)
            except asyncio.CancelledError:
                pass
            finally:
                with self._lock:
                    if self._task is my_task:
                        self._task = None

        self._task = asyncio.create_task(_loop())
        return self.snapshot()

    def stop(self, notify: bool = True, record_stop: bool = True) -> BurnInState:
        task = self._task
        self._task = None
        if task is not None and not task.done():
            task.cancel()
        stop_rows: List[List[object]] = []
        with self._lock:
            was_running = self.state.running
            self.state.running = False
            self.state.remaining_s = 0
            if was_running:
                self.state.ended_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                if record_stop:
                    el = max(0, int(time.monotonic() - self._start_mono)) if self._start_mono > 0 else self.state.elapsed_s
                    self._record_event_locked("STOP", "INFO", "Burn-In stopped by operator", el, stop_rows)
            self.state.verdict = self._compute_verdict_locked()
        self._append_csv_rows(stop_rows)
        if notify:
            self._on_change()
        return self.snapshot()

    def add_marker(self, label: str) -> BurnInEvent:
        clean = (label or "").strip()[:120]
        if not clean:
            raise ValueError("Event marker label cannot be empty")
        marker_rows: List[List[object]] = []
        with self._lock:
            el = (
                max(0, int(time.monotonic() - self._start_mono))
                if self.state.running and self._start_mono > 0
                else self.state.elapsed_s
            )
            ev = self._record_event_locked("MARKER", "INFO", clean, el, marker_rows)
        self._append_csv_rows(marker_rows)
        self._on_change()
        return ev

    def _build_fallback_csv_text(self, samples: List[BurnInSample], events: List[BurnInEvent]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(_CSV_HEADER)
        for s in samples:
            writer.writerow(
                [
                    _csv_safe(v)
                    for v in [
                        "SAMPLE",
                        s.ts,
                        s.elapsed_s,
                        s.seq,
                        "1" if s.carrier_up else "0",
                        s.speed_mbps if s.speed_mbps is not None else "",
                        s.rx_crc_total,
                        s.crc_delta,
                        s.ping_ms if s.ping_ms is not None else "",
                        s.jitter_ms if s.jitter_ms is not None else "",
                        "1" if s.ping_ok else "0",
                        "",
                        "",
                        "",
                    ]
                ]
            )
        for ev in events:
            writer.writerow(
                [
                    _csv_safe(v)
                    for v in [
                        "EVENT",
                        ev.ts,
                        ev.elapsed_s,
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        ev.kind,
                        ev.severity,
                        ev.detail,
                    ]
                ]
            )
        return buf.getvalue()

    def export_csv(self) -> str:
        with self._lock:
            samples = list(self._samples_ring)
            events = list(self._events_ring)
        with self._csv_lock:
            if self._csv_path.is_file():
                try:
                    return self._csv_path.read_text(encoding="utf-8")
                except OSError:
                    pass
        return self._build_fallback_csv_text(samples, events)

    def iter_csv_chunks(self, chunk_size: int = 32768):
        """Yield UTF-8 CSV bytes in bounded chunks without holding self._lock or reading full files into RAM."""
        with self._lock:
            samples = list(self._samples_ring)
            events = list(self._events_ring)
        with self._csv_lock:
            if self._csv_path.is_file():
                try:
                    with open(self._csv_path, "rb") as fh:
                        while True:
                            chunk = fh.read(chunk_size)
                            if not chunk:
                                return
                            yield chunk
                except OSError:
                    pass
        data = self._build_fallback_csv_text(samples, events).encode("utf-8")
        for i in range(0, len(data), chunk_size):
            yield data[i : i + chunk_size]

    def snapshot(self) -> BurnInState:
        with self._lock:
            snap = self.state.model_copy(deep=True)
            if snap.running and self._start_mono > 0:
                el = max(0, int(time.monotonic() - self._start_mono))
                snap.elapsed_s = el
                snap.remaining_s = max(0, self._duration_sec - el)
            snap.recent_samples = [s.model_copy() for s in list(self._samples_ring)[-MAX_RECENT_SAMPLES:]]
            snap.events = [e.model_copy() for e in list(self._events_ring)[-100:]]
            return snap

    def shutdown(self) -> None:
        self.stop(notify=False, record_stop=False)
