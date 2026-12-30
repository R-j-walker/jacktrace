"""Leave-Behind SLA / Branch Probe with SQLite rollups, transition webhooks & Prometheus /metrics."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import json
import math
import os
import random
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from .audit import DATA_DIR, DEFAULT_DB_PATH, _csv_safe
from .diagnostics import _sync_single_ping, validate_host_target
from .models import SlaAlertEvent, SlaProbeState, SlaSample, TesterSnapshot
from .net_config import resolve_and_validate_host_ips, validate_outbound_url
from .sync_client import _NoRedirectHandler, _PinnedHTTPHandler, _PinnedHTTPSHandler, _post_webhook_sync

DEFAULT_SLA_SETTINGS_PATH = DATA_DIR / "sla_settings.json"
MAX_SLA_SAMPLES_KEEP = 20000
MAX_SLA_DAYS_KEEP = 30
ALERT_COOLDOWN_SEC = 600.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _probe_http_and_tls_sync(url: str, timeout: float = 5.0) -> Tuple[Optional[int], Optional[float], Optional[int], str]:
    """Fetch HTTP status/RTT and leaf TLS certificate days remaining (SSRF-pinned, no redirects)."""
    try:
        clean_url = validate_outbound_url(url, "SLA HTTP URL", resolve_dns=False)
        parsed = urllib.parse.urlparse(clean_url)
        host = (parsed.hostname or "").strip().lower()
        scheme = parsed.scheme.lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        valid_ips = resolve_and_validate_host_ips(host, port, "SLA HTTP URL")
        pinned_ip = valid_ips[0]

        t0 = time.monotonic()
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            _PinnedHTTPHandler(pinned_ip),
            _PinnedHTTPSHandler(pinned_ip),
        )
        req = urllib.request.Request(clean_url, method="HEAD", headers={"User-Agent": "JackTrace-SLA/2.0"})
        status_code: Optional[int] = None
        try:
            with opener.open(req, timeout=timeout) as resp:
                status_code = int(getattr(resp, "status", 200))
        except Exception as exc:
            code = getattr(exc, "code", None)
            if isinstance(code, int):
                status_code = code
            else:
                return None, None, None, str(exc)[:90]
        http_ms = round((time.monotonic() - t0) * 1000.0, 1)

        tls_days: Optional[int] = None
        if scheme == "https":
            try:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                with socket.create_connection((pinned_ip, port), timeout=timeout) as raw_sock:
                    with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                        cert = tls_sock.getpeercert()
                        not_after = cert.get("notAfter") if cert else None
                        if not_after:
                            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            tls_days = max(-365, (dt - datetime.now(timezone.utc)).days)
            except Exception:
                tls_days = None

        return status_code, http_ms, tls_days, ""
    except Exception as exc:
        return None, None, None, str(exc)[:90]


def _probe_dns_rtt_sync(query: str) -> Tuple[Optional[float], str]:
    t0 = time.monotonic()
    try:
        socket.getaddrinfo(query, 80, type=socket.SOCK_STREAM)
        return round((time.monotonic() - t0) * 1000.0, 1), ""
    except OSError as exc:
        return None, str(exc)[:80]


def _prom_escape(val: str) -> str:
    return (val or "").replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


def render_prometheus_metrics(snap: TesterSnapshot) -> str:
    """Render standard Prometheus text exposition format (0.0.4) from a TesterSnapshot."""
    iface = _prom_escape(snap.link.iface)
    host = _prom_escape(snap.system.hostname)
    sla = snap.sla
    lines: List[str] = [
        "# HELP jacktrace_link_up Physical Ethernet carrier state (1=up, 0=down).",
        "# TYPE jacktrace_link_up gauge",
        f'jacktrace_link_up{{host="{host}",iface="{iface}"}} {1 if snap.link.carrier_up else 0}',
        "# HELP jacktrace_link_speed_mbps Negotiated link speed in Mbps.",
        "# TYPE jacktrace_link_speed_mbps gauge",
        f'jacktrace_link_speed_mbps{{host="{host}",iface="{iface}"}} {snap.link.speed_mbps or 0}',
        "# HELP jacktrace_link_rx_crc_errors Cumulative RX CRC error counter.",
        "# TYPE jacktrace_link_rx_crc_errors counter",
        f'jacktrace_link_rx_crc_errors{{host="{host}",iface="{iface}"}} {snap.link.rx_crc_errors}',
        "# HELP jacktrace_poe_allocated_watts Negotiated PoE wattage.",
        "# TYPE jacktrace_poe_allocated_watts gauge",
        f'jacktrace_poe_allocated_watts{{host="{host}"}} {snap.poe.allocated_watts or 0.0:.2f}',
    ]
    if snap.system.cpu_temp_c is not None:
        lines += [
            "# HELP jacktrace_cpu_temp_celsius Device CPU temperature.",
            "# TYPE jacktrace_cpu_temp_celsius gauge",
            f'jacktrace_cpu_temp_celsius{{host="{host}"}} {snap.system.cpu_temp_c:.1f}',
        ]
    tgt = _prom_escape(sla.ping_target)
    lines += [
        "# HELP jacktrace_sla_up Latest SLA probe reachability (1=up, 0=down).",
        "# TYPE jacktrace_sla_up gauge",
        f'jacktrace_sla_up{{host="{host}",target="{tgt}"}} {1 if sla.current_up else 0}',
        "# HELP jacktrace_sla_samples_total Total SLA samples recorded.",
        "# TYPE jacktrace_sla_samples_total counter",
        f'jacktrace_sla_samples_total{{host="{host}",target="{tgt}"}} {sla.samples_total}',
        "# HELP jacktrace_sla_outages_24h Outage transitions detected in last 24h.",
        "# TYPE jacktrace_sla_outages_24h gauge",
        f'jacktrace_sla_outages_24h{{host="{host}",target="{tgt}"}} {sla.outages_24h}',
    ]
    if sla.uptime_24h_pct is not None:
        lines += [
            "# HELP jacktrace_sla_uptime_24h_percent 24-hour SLA uptime percentage.",
            "# TYPE jacktrace_sla_uptime_24h_percent gauge",
            f'jacktrace_sla_uptime_24h_percent{{host="{host}",target="{tgt}"}} {sla.uptime_24h_pct:.2f}',
        ]
    if sla.avg_ping_ms is not None:
        lines += [
            "# HELP jacktrace_sla_ping_avg_ms 24-hour average SLA ping RTT in ms.",
            "# TYPE jacktrace_sla_ping_avg_ms gauge",
            f'jacktrace_sla_ping_avg_ms{{host="{host}",target="{tgt}"}} {sla.avg_ping_ms:.2f}',
        ]
    if sla.p95_ping_ms is not None:
        lines += [
            "# HELP jacktrace_sla_ping_p95_ms 24-hour p95 SLA ping RTT in ms.",
            "# TYPE jacktrace_sla_ping_p95_ms gauge",
            f'jacktrace_sla_ping_p95_ms{{host="{host}",target="{tgt}"}} {sla.p95_ping_ms:.2f}',
        ]
    if sla.tls_days_left is not None:
        lines += [
            "# HELP jacktrace_sla_tls_days_remaining Days until monitored HTTPS certificate expires.",
            "# TYPE jacktrace_sla_tls_days_remaining gauge",
            f'jacktrace_sla_tls_days_remaining{{host="{host}",target="{tgt}"}} {sla.tls_days_left}',
        ]
    return "\n".join(lines) + "\n"


class SlaProbeManager:
    """Continuous unattended SLA monitor with SQLite history, webhooks & Prometheus export."""

    def __init__(
        self,
        db_path: Path = DEFAULT_DB_PATH,
        settings_path: Path = DEFAULT_SLA_SETTINGS_PATH,
        on_change: Optional[Callable[[], None]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.settings_path = Path(settings_path)
        self._on_change = on_change or (lambda: None)
        self._db_lock = threading.Lock()
        self._task: Optional[asyncio.Task] = None
        self._running = False
        self._started_at: Optional[str] = None
        self._last_check_at: Optional[str] = None
        self._status = "Idle"
        self._last_up: Optional[bool] = None
        self._last_alert_ts: dict[str, float] = {}
        self._demo_tick = 0
        self._config = {
            "interval_sec": 300,
            "ping_target": "1.1.1.1",
            "dns_query": "cloudflare.com",
            "http_url": "https://1.1.1.1",
            "webhook_url": "",
            "webhook_token": "",
            "webhook_enabled": False,
            "prometheus_enabled": False,
            "latency_warn_ms": 150.0,
            "tls_warn_days": 21,
        }
        self._load_settings()
        self._init_db()

    @property
    def prometheus_enabled(self) -> bool:
        return bool(self._config.get("prometheus_enabled", False))

    def set_paths(self, db_path: Path, settings_path: Path) -> None:
        self.db_path = Path(db_path)
        self.settings_path = Path(settings_path)
        self._load_settings()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_db(self) -> None:
        with self._db_lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sla_samples (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        up INTEGER NOT NULL,
                        ping_ms REAL,
                        dns_ms REAL,
                        http_status INTEGER,
                        http_ms REAL,
                        tls_days_left INTEGER,
                        wan_down_mbps REAL,
                        detail TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_sla_samples_ts ON sla_samples(ts DESC)")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sla_alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        message TEXT NOT NULL,
                        webhook_ok INTEGER
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_sla_alerts_ts ON sla_alerts(ts DESC)")

    def _load_settings(self) -> None:
        if not self.settings_path.is_file():
            return
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k in self._config:
                    if k in data:
                        self._config[k] = data[k]
        except Exception:
            pass

    def _save_settings(self) -> None:
        self.settings_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".sla_", suffix=".tmp", dir=str(self.settings_path.parent))
        os.close(fd)
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(self._config, fh, indent=2)
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, self.settings_path)

    def update_config(
        self,
        interval_sec: Optional[int] = None,
        ping_target: Optional[str] = None,
        dns_query: Optional[str] = None,
        http_url: Optional[str] = None,
        webhook_url: Optional[str] = None,
        webhook_token: Optional[str] = None,
        webhook_enabled: Optional[bool] = None,
        prometheus_enabled: Optional[bool] = None,
        latency_warn_ms: Optional[float] = None,
        tls_warn_days: Optional[int] = None,
    ) -> SlaProbeState:
        if interval_sec is not None:
            self._config["interval_sec"] = max(60, min(3600, int(interval_sec)))
        if ping_target is not None:
            self._config["ping_target"] = validate_host_target(ping_target)
        if dns_query is not None:
            self._config["dns_query"] = validate_host_target(dns_query)
        if http_url is not None:
            clean_http = http_url.strip()
            self._config["http_url"] = validate_outbound_url(clean_http, "SLA HTTP URL") if clean_http else ""
        if webhook_url is not None:
            clean_wh = webhook_url.strip()
            self._config["webhook_url"] = validate_outbound_url(clean_wh, "SLA Webhook URL") if clean_wh else ""
        if webhook_token is not None:
            self._config["webhook_token"] = webhook_token.strip()[:256]
        if webhook_enabled is not None:
            self._config["webhook_enabled"] = bool(webhook_enabled)
        if prometheus_enabled is not None:
            self._config["prometheus_enabled"] = bool(prometheus_enabled)
        if latency_warn_ms is not None:
            self._config["latency_warn_ms"] = max(10.0, min(5000.0, float(latency_warn_ms)))
        if tls_warn_days is not None:
            self._config["tls_warn_days"] = max(1, min(365, int(tls_warn_days)))
        self._save_settings()
        self._on_change()
        return self.snapshot()

    def _record_sample(self, sample: SlaSample) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=MAX_SLA_DAYS_KEEP)).strftime("%Y-%m-%d %H:%M:%S")
        with self._db_lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute(
                    """
                    INSERT INTO sla_samples (ts, up, ping_ms, dns_ms, http_status, http_ms, tls_days_left, wan_down_mbps, detail)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sample.ts,
                        1 if sample.up else 0,
                        sample.ping_ms,
                        sample.dns_ms,
                        sample.http_status,
                        sample.http_ms,
                        sample.tls_days_left,
                        sample.wan_down_mbps,
                        sample.detail[:160],
                    ),
                )
                conn.execute("DELETE FROM sla_samples WHERE ts < ?", (cutoff,))
                conn.execute(
                    """
                    DELETE FROM sla_samples WHERE id NOT IN (
                        SELECT id FROM sla_samples ORDER BY id DESC LIMIT ?
                    )
                    """,
                    (MAX_SLA_SAMPLES_KEEP,),
                )

    def _emit_alert(self, kind: str, severity: str, message: str, demo_mode: bool, cooldown: bool = True) -> None:
        now_m = time.monotonic()
        if cooldown and (now_m - self._last_alert_ts.get(kind, 0.0)) < ALERT_COOLDOWN_SEC:
            return
        self._last_alert_ts[kind] = now_m
        wh_ok: Optional[bool] = None
        if self._config.get("webhook_enabled") and self._config.get("webhook_url"):
            if demo_mode:
                wh_ok = True
            else:
                payload = {
                    "event": kind,
                    "severity": severity,
                    "message": message,
                    "target": self._config["ping_target"],
                    "timestamp": _now_iso(),
                }
                wh_ok, _ = _post_webhook_sync(
                    self._config["webhook_url"],
                    self._config.get("webhook_token", ""),
                    payload,
                    timeout=5.0,
                )
        with self._db_lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute(
                    "INSERT INTO sla_alerts (ts, kind, severity, message, webhook_ok) VALUES (?, ?, ?, ?, ?)",
                    (_now_iso(), kind, severity, message[:200], None if wh_ok is None else (1 if wh_ok else 0)),
                )
                conn.execute(
                    "DELETE FROM sla_alerts WHERE id NOT IN (SELECT id FROM sla_alerts ORDER BY id DESC LIMIT 200)"
                )

    def _run_one_probe_sync(self, iface: str, demo_mode: bool) -> SlaSample:
        ts = _now_iso()
        if demo_mode:
            self._demo_tick += 1
            is_dip = (self._demo_tick % 9 == 0)
            ping_ms = round(random.uniform(11.0, 22.0) + (165.0 if is_dip else 0.0), 1)
            dns_ms = round(random.uniform(4.0, 11.0), 1)
            http_ms = round(random.uniform(18.0, 42.0), 1)
            return SlaSample(
                ts=ts,
                up=True,
                ping_ms=ping_ms,
                dns_ms=dns_ms,
                http_status=200,
                http_ms=http_ms,
                tls_days_left=54,
                detail="Demo SLA check OK" + (" (latency spike)" if is_dip else ""),
            )

        ping_ms = _sync_single_ping(self._config["ping_target"], iface)
        dns_ms, dns_err = _probe_dns_rtt_sync(self._config["dns_query"])
        http_status: Optional[int] = None
        http_ms: Optional[float] = None
        tls_days: Optional[int] = None
        http_err = ""
        if self._config.get("http_url"):
            http_status, http_ms, tls_days, http_err = _probe_http_and_tls_sync(self._config["http_url"])
        up = (ping_ms is not None) or (http_status is not None and http_status < 500)
        parts = []
        if ping_ms is None:
            parts.append("ping timeout")
        if dns_err:
            parts.append(f"dns: {dns_err}")
        if http_err:
            parts.append(f"http: {http_err}")
        return SlaSample(
            ts=ts,
            up=up,
            ping_ms=ping_ms,
            dns_ms=dns_ms,
            http_status=http_status,
            http_ms=http_ms,
            tls_days_left=tls_days,
            detail="; ".join(parts) if parts else "OK",
        )

    async def start(self, iface: str, demo_mode: bool) -> SlaProbeState:
        if self._running:
            return self.snapshot()
        self._running = True
        self._started_at = _now_iso()
        self._status = "Monitoring (Demo)" if demo_mode else f"Monitoring every {self._config['interval_sec']}s"
        self._on_change()

        async def _loop() -> None:
            try:
                while self._running:
                    sample = await asyncio.to_thread(self._run_one_probe_sync, iface, demo_mode)
                    self._record_sample(sample)
                    self._last_check_at = sample.ts
                    if self._last_up is True and not sample.up:
                        self._emit_alert("OUTAGE_START", "FAIL", f"Target {self._config['ping_target']} unreachable", demo_mode, cooldown=False)
                    elif self._last_up is False and sample.up:
                        self._emit_alert("OUTAGE_RECOVERED", "INFO", f"Target {self._config['ping_target']} recovered", demo_mode, cooldown=False)
                    self._last_up = sample.up
                    if sample.ping_ms is not None and sample.ping_ms > float(self._config["latency_warn_ms"]):
                        self._emit_alert(
                            "HIGH_LATENCY",
                            "WARN",
                            f"Ping {sample.ping_ms:.1f}ms > {self._config['latency_warn_ms']:.0f}ms threshold",
                            demo_mode,
                        )
                    if sample.tls_days_left is not None and sample.tls_days_left <= int(self._config["tls_warn_days"]):
                        self._emit_alert(
                            "TLS_EXPIRING",
                            "WARN",
                            f"TLS certificate expires in {sample.tls_days_left} days",
                            demo_mode,
                        )
                    self._status = f"Last OK {sample.ts[-8:]}" if sample.up else f"OUTAGE {sample.ts[-8:]}"
                    self._on_change()
                    sleep_s = 3.0 if demo_mode else float(self._config["interval_sec"])
                    await asyncio.sleep(sleep_s)
            except asyncio.CancelledError:
                pass
            finally:
                self._running = False
                self._task = None
                if self._status.startswith(("Monitoring", "Last", "OUTAGE")):
                    self._status = "Stopped"
                self._on_change()

        self._task = asyncio.create_task(_loop())
        return self.snapshot()

    def stop(self) -> SlaProbeState:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
        self._task = None
        self._status = "Stopped"
        self._on_change()
        return self.snapshot()

    def test_webhook(self, demo_mode: bool) -> Tuple[bool, str]:
        if demo_mode:
            self._emit_alert("TEST_ALERT", "INFO", "Demo SLA test webhook delivered", True, cooldown=False)
            self._on_change()
            return True, "Demo test alert recorded"
        url = self._config.get("webhook_url", "")
        if not url:
            return False, "No SLA webhook URL configured"
        ok, detail = _post_webhook_sync(
            url,
            self._config.get("webhook_token", ""),
            {"event": "TEST_ALERT", "severity": "INFO", "message": "JackTrace SLA webhook test", "timestamp": _now_iso()},
        )
        with self._db_lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute(
                    "INSERT INTO sla_alerts (ts, kind, severity, message, webhook_ok) VALUES (?, ?, ?, ?, ?)",
                    (_now_iso(), "TEST_ALERT", "INFO" if ok else "WARN", detail[:200], 1 if ok else 0),
                )
        self._on_change()
        return ok, detail

    def export_csv_text(self) -> str:
        with self._db_lock:
            with contextlib.closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT ts, up, ping_ms, dns_ms, http_status, http_ms, tls_days_left, detail FROM sla_samples ORDER BY id DESC LIMIT 5000"
                ).fetchall()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Timestamp UTC", "Up", "Ping (ms)", "DNS (ms)", "HTTP Status", "HTTP (ms)", "TLS Days Left", "Detail"])
        for r in reversed(rows):
            w.writerow([
                _csv_safe(r["ts"]),
                "UP" if r["up"] else "DOWN",
                r["ping_ms"] if r["ping_ms"] is not None else "",
                r["dns_ms"] if r["dns_ms"] is not None else "",
                r["http_status"] if r["http_status"] is not None else "",
                r["http_ms"] if r["http_ms"] is not None else "",
                r["tls_days_left"] if r["tls_days_left"] is not None else "",
                _csv_safe(r["detail"]),
            ])
        return buf.getvalue()

    def snapshot(self) -> SlaProbeState:
        now = datetime.now(timezone.utc)
        cut_24 = (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        cut_7d = (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        with self._db_lock:
            with contextlib.closing(self._connect()) as conn:
                total_cnt = int(conn.execute("SELECT COUNT(*) FROM sla_samples").fetchone()[0])
                r24 = conn.execute(
                    "SELECT up, ping_ms FROM sla_samples WHERE ts >= ? ORDER BY id ASC", (cut_24,)
                ).fetchall()
                r7d = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(SUM(up),0) AS u FROM sla_samples WHERE ts >= ?", (cut_7d,)
                ).fetchone()
                recent_rows = conn.execute(
                    "SELECT ts, up, ping_ms, dns_ms, http_status, http_ms, tls_days_left, wan_down_mbps, detail FROM sla_samples ORDER BY id DESC LIMIT 40"
                ).fetchall()
                alert_rows = conn.execute(
                    "SELECT ts, kind, severity, message, webhook_ok FROM sla_alerts ORDER BY id DESC LIMIT 15"
                ).fetchall()

        up_24 = None
        avg_ping = None
        p95_ping = None
        outages_24 = 0
        if r24:
            up_24 = round(100.0 * sum(1 for x in r24 if x["up"]) / len(r24), 2)
            pings = sorted(float(x["ping_ms"]) for x in r24 if x["ping_ms"] is not None)
            if pings:
                avg_ping = round(sum(pings) / len(pings), 1)
                idx = min(len(pings) - 1, max(0, int(math.ceil(0.95 * len(pings))) - 1))
                p95_ping = round(pings[idx], 1)
            prev_up = True
            for x in r24:
                cur_up = bool(x["up"])
                if prev_up and not cur_up:
                    outages_24 += 1
                prev_up = cur_up

        up_7d = round(100.0 * int(r7d["u"]) / int(r7d["c"]), 2) if (r7d and int(r7d["c"]) > 0) else None
        recent_samples = [
            SlaSample(
                ts=r["ts"],
                up=bool(r["up"]),
                ping_ms=r["ping_ms"],
                dns_ms=r["dns_ms"],
                http_status=r["http_status"],
                http_ms=r["http_ms"],
                tls_days_left=r["tls_days_left"],
                wan_down_mbps=r["wan_down_mbps"],
                detail=r["detail"],
            )
            for r in reversed(recent_rows)
        ]
        alerts = [
            SlaAlertEvent(
                ts=r["ts"],
                kind=r["kind"],
                severity=r["severity"],
                message=r["message"],
                webhook_ok=None if r["webhook_ok"] is None else bool(r["webhook_ok"]),
            )
            for r in alert_rows
        ]
        latest = recent_samples[-1] if recent_samples else None

        return SlaProbeState(
            running=self._running,
            interval_sec=int(self._config["interval_sec"]),
            ping_target=str(self._config["ping_target"]),
            dns_query=str(self._config["dns_query"]),
            http_url=str(self._config["http_url"]),
            webhook_url=str(self._config["webhook_url"]),
            has_webhook_token=bool(self._config.get("webhook_token")),
            webhook_enabled=bool(self._config["webhook_enabled"]),
            prometheus_enabled=bool(self._config["prometheus_enabled"]),
            latency_warn_ms=float(self._config["latency_warn_ms"]),
            tls_warn_days=int(self._config["tls_warn_days"]),
            started_at=self._started_at,
            last_check_at=self._last_check_at or (latest.ts if latest else None),
            samples_total=total_cnt,
            uptime_24h_pct=up_24,
            uptime_7d_pct=up_7d,
            avg_ping_ms=avg_ping,
            p95_ping_ms=p95_ping,
            outages_24h=outages_24,
            last_http_status=latest.http_status if latest else None,
            tls_days_left=latest.tls_days_left if latest else None,
            current_up=latest.up if latest else None,
            status=self._status,
            recent_samples=recent_samples,
            alerts=alerts,
        )

    def shutdown(self) -> None:
        self.stop()
