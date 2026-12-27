import asyncio
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .dns_diag import run_dns_comparison
from .models import (
    DiagnosticsState,
    DiscoveredService,
    DnsDiagState,
    IperfState,
    MtrHopStats,
    MtrMonitorState,
    MtuTestState,
    PingMonitorState,
    PingSample,
    SpeedTestState,
    TracerouteHop,
    TracerouteState,
)
from .probes import _detect_iface_dns
from .service_discovery import IperfMdnsAdvertiser

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DIAG_SETTINGS_PATH = BASE_DIR / "data" / "diag_settings.json"
DEFAULT_IPERF_TARGETS = ["192.168.0.1", "172.24.10.5"]

SPEEDTEST_DL_STREAMS = 4
SPEEDTEST_UL_STREAMS = 4
SPEEDTEST_DL_DURATION_S = 8.0
SPEEDTEST_UL_DURATION_S = 7.0
SPEEDTEST_RAMP_S = 1.5
SPEEDTEST_DL_CHUNK_BYTES = 25_000_000
SPEEDTEST_READ_BUF = 65536

_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]+$")
_PING_MS_RE = re.compile(r"time\s*([<=])\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
_IP_TOKEN_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)")
_HOP_RTT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)


def validate_host_target(target: str) -> str:
    """Validate and normalize an IP address or hostname, rejecting shell metacharacters."""
    cleaned = (target or "").strip()
    if not cleaned or len(cleaned) > 253 or cleaned.startswith("-") or not _HOST_RE.match(cleaned):
        raise ValueError(f"Invalid target host or IP: {target!r}")
    return cleaned


def parse_single_ping_ms(output: str) -> Optional[float]:
    """Extract RTT in ms from Linux or Windows single-ping stdout."""
    if not output:
        return None
    m = _PING_MS_RE.search(output)
    if not m:
        return None
    op, num = m.group(1), float(m.group(2))
    if op == "<" and num <= 1.0:
        return 0.5
    return round(num, 2)


def parse_traceroute_output(text: str) -> List[TracerouteHop]:
    """Parse `traceroute -n` and `tracepath -n` output into structured hops."""
    hops: List[TracerouteHop] = []
    if not text:
        return hops

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "[LOCALHOST]" in line or line.lower().startswith("traceroute to"):
            continue

        m = re.match(r"^(\d+)(?:\??:)?\s+(.+)$", line)
        if not m:
            continue

        hop_num = int(m.group(1))
        rest = m.group(2).strip()
        low = rest.lower()
        if rest.startswith("*") or "no reply" in low:
            hops.append(TracerouteHop(hop=hop_num, host="*", ip="*", rtt_ms=None, loss=True))
            continue

        # Extract host/ip token and RTT
        first_tok = rest.split()[0]
        ip_m = _IP_TOKEN_RE.search(rest)
        ip_str = ip_m.group(1) if ip_m else first_tok
        host_str = first_tok if first_tok != ip_str and not first_tok.startswith("(") else ip_str

        rtt_m = _HOP_RTT_RE.search(rest)
        rtt_val = round(float(rtt_m.group(1)), 2) if rtt_m else None

        hops.append(TracerouteHop(hop=hop_num, host=host_str, ip=ip_str, rtt_ms=rtt_val, loss=False))

    return hops


def get_iface_ipv4(iface: str) -> str:
    """Return the first IPv4 address assigned to `iface` on Linux, else '—'."""
    if os.name == "nt" or not iface:
        return "—"
    try:
        proc = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", iface],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", proc.stdout or "")
        return m.group(1) if m else "—"
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return "—"


def resolve_egress_route(target_ip: str = "1.1.1.1") -> Tuple[str, str]:
    """Return `(egress_iface, src_ip)` selected by Linux routing table for `target_ip`."""
    if os.name == "nt":
        return "—", "—"
    try:
        proc = subprocess.run(
            ["ip", "route", "get", target_ip],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        out = proc.stdout or ""
        m_dev = re.search(r"\bdev\s+(\S+)", out)
        m_src = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", out)
        return (m_dev.group(1) if m_dev else "—", m_src.group(1) if m_src else "—")
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return "—", "—"


def resolve_diag_egress(
    eth_iface: str,
    wifi_iface: str,
    iface_mode: str,
    target: str,
    demo_mode: bool,
) -> Tuple[str, str, str, bool, str]:
    """Resolve `(norm_mode, eg_if, eg_ip, force_bind, err_msg)` for ping, trace, MTU, and speedtest."""
    norm_mode = iface_mode if iface_mode in ("auto", "eth", "wifi") else "auto"
    if demo_mode or os.name == "nt":
        eg_if = wifi_iface if norm_mode == "wifi" else eth_iface
        eg_ip = "192.0.2.110" if norm_mode == "wifi" else "172.24.10.84"
        return norm_mode, eg_if, eg_ip, False, ""

    if norm_mode == "eth":
        eg_if = eth_iface
        eg_ip = get_iface_ipv4(eg_if)
        err = f"No IPv4 on {eg_if}" if eg_ip in ("—", "") else ""
        return norm_mode, eg_if, eg_ip, True, err

    if norm_mode == "wifi":
        eg_if = wifi_iface
        eg_ip = get_iface_ipv4(eg_if)
        err = f"No IPv4 on {eg_if}" if eg_ip in ("—", "") else ""
        return norm_mode, eg_if, eg_ip, True, err

    route_ip = "1.1.1.1"
    clean_tgt = (target or "").strip()
    if clean_tgt:
        try:
            ipaddress.ip_address(clean_tgt)
            route_ip = clean_tgt
        except ValueError:
            try:
                route_ip = socket.gethostbyname(clean_tgt)
            except OSError:
                route_ip = "1.1.1.1"
    eg_if, eg_ip = resolve_egress_route(route_ip)
    return norm_mode, eg_if, eg_ip, False, ""


class BoundHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a specific Linux interface (`SO_BINDTODEVICE`) and source IP."""

    def __init__(self, host: str, bind_iface: Optional[str] = None, **kwargs):
        self._bind_iface = bind_iface
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if self.timeout is not None:
                sock.settimeout(self.timeout)
            if self._bind_iface and hasattr(socket, "SO_BINDTODEVICE"):
                sock.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_BINDTODEVICE,
                    self._bind_iface.encode("utf-8") + b"\x00",
                )
            if self.source_address:
                sock.bind(self.source_address)
            sock.connect((self.host, self.port))
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
                server_hostname = self._tunnel_host
            else:
                server_hostname = self.host
            ctx = getattr(self, "_context", None) or ssl.create_default_context()
            if hasattr(ssl, "TLSVersion"):
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self.sock = ctx.wrap_socket(sock, server_hostname=server_hostname)
        except Exception:
            sock.close()
            raise


def grade_bufferbloat(unloaded_ms: Optional[float], loaded_ms: Optional[float]) -> str:
    """Grade loaded latency inflation (A+ through F) matching Waveform/Cloudflare convention."""
    if unloaded_ms is None or loaded_ms is None:
        return "—"
    delta = max(0.0, loaded_ms - unloaded_ms)
    if delta <= 5.0:
        return "A+"
    if delta <= 15.0:
        return "A"
    if delta <= 30.0:
        return "B"
    if delta <= 60.0:
        return "C"
    if delta <= 150.0:
        return "D"
    return "F"


def parse_iperf3_json(raw_json: str) -> Tuple[Optional[float], Optional[float], Optional[int]]:
    """Extract (tx_mbps, rx_mbps, retransmits) from `iperf3 -J` JSON stdout."""
    data = json.loads(raw_json)
    end = data.get("end", {})
    sent = end.get("sum_sent", {}) or {}
    recv = end.get("sum_received", {}) or {}

    tx_bps = sent.get("bits_per_second")
    rx_bps = recv.get("bits_per_second")
    retrans = sent.get("retransmits")

    tx_mbps = round(float(tx_bps) / 1_000_000.0, 1) if tx_bps is not None else None
    rx_mbps = round(float(rx_bps) / 1_000_000.0, 1) if rx_bps is not None else None
    retrans_int = int(retrans) if retrans is not None else None
    return tx_mbps, rx_mbps, retrans_int


def parse_iperf3_result(raw_json: str, mode: str = "upload") -> Dict[str, Any]:
    """Parse mode-aware `iperf3 -J` output into TX/RX Mbps, retransmits, and UDP jitter/loss."""
    norm_mode = mode if mode in ("upload", "download", "bidir", "udp") else "upload"
    data = json.loads(raw_json)
    end = data.get("end", {}) or {}
    sent = end.get("sum_sent", {}) or {}
    recv = end.get("sum_received", {}) or {}
    udp_sum = end.get("sum", {}) or {}
    sent_rev = end.get("sum_sent_bidir_reverse", {}) or {}
    recv_rev = end.get("sum_received_bidir_reverse", {}) or {}

    def _bps_to_mbps(val: Any) -> Optional[float]:
        return round(float(val) / 1_000_000.0, 1) if val is not None else None

    if norm_mode == "download":
        rx_bps = recv.get("bits_per_second")
        if rx_bps is None:
            rx_bps = sent.get("bits_per_second")
        retrans = sent.get("retransmits")
        if retrans is None:
            retrans = recv.get("retransmits")
        return {
            "tx_mbps": None,
            "rx_mbps": _bps_to_mbps(rx_bps),
            "retransmits": int(retrans) if retrans is not None else None,
            "jitter_ms": None,
            "lost_packets": None,
            "lost_percent": None,
        }

    if norm_mode == "bidir":
        tx_mbps = _bps_to_mbps(sent.get("bits_per_second"))
        rx_bps = recv_rev.get("bits_per_second")
        if rx_bps is None:
            rx_bps = sent_rev.get("bits_per_second")
        if rx_bps is None:
            rx_bps = recv.get("bits_per_second")
        r_fwd = sent.get("retransmits") or 0
        r_rev = sent_rev.get("retransmits") or 0
        retrans_val = (
            int(r_fwd) + int(r_rev)
            if (sent.get("retransmits") is not None or sent_rev.get("retransmits") is not None)
            else None
        )
        return {
            "tx_mbps": tx_mbps,
            "rx_mbps": _bps_to_mbps(rx_bps),
            "retransmits": retrans_val,
            "jitter_ms": None,
            "lost_packets": None,
            "lost_percent": None,
        }

    if norm_mode == "udp":
        udp_src = udp_sum or recv or sent
        bps = udp_src.get("bits_per_second")
        if bps is None:
            bps = sent.get("bits_per_second")
        jit = udp_src.get("jitter_ms")
        lost_pkts = udp_src.get("lost_packets")
        lost_pct = udp_src.get("lost_percent")
        return {
            "tx_mbps": _bps_to_mbps(bps),
            "rx_mbps": None,
            "retransmits": None,
            "jitter_ms": round(float(jit), 2) if jit is not None else None,
            "lost_packets": int(lost_pkts) if lost_pkts is not None else None,
            "lost_percent": round(float(lost_pct), 2) if lost_pct is not None else None,
        }

    # Default upload mode (client -> server only; never misreport TX ack rate as RX download)
    retrans = sent.get("retransmits")
    return {
        "tx_mbps": _bps_to_mbps(sent.get("bits_per_second")),
        "rx_mbps": None,
        "retransmits": int(retrans) if retrans is not None else None,
        "jitter_ms": None,
        "lost_packets": None,
        "lost_percent": None,
    }


def _sync_single_ping(target: str, iface: Optional[str] = None, timeout_s: float = 1.2) -> Optional[float]:
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout_s * 1000)), target]
    else:
        cmd = ["ping"]
        if iface and iface != "—":
            cmd.extend(["-I", iface])
        cmd.extend(["-c", "1", "-W", str(max(1, int(round(timeout_s)))), "--", target])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 1.0, check=False)
        if proc.returncode != 0 and "time" not in proc.stdout.lower():
            return None
        return parse_single_ping_ms(proc.stdout)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def _sync_df_ping(target: str, iface: Optional[str] = None, payload_size: int = 1472) -> bool:
    """Send 1 Do-Not-Fragment ICMP packet of given payload size."""
    if os.name == "nt":
        cmd = ["ping", "-f", "-n", "1", "-w", "1000", "-l", str(payload_size), target]
    else:
        cmd = ["ping"]
        if iface and iface != "—":
            cmd.extend(["-I", iface])
        cmd.extend(["-M", "do", "-c", "1", "-W", "1", "-s", str(payload_size), "--", target])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=2.5, check=False)
        return proc.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


class DiagnosticsManager:
    def __init__(
        self,
        on_change: Optional[Callable[[], None]] = None,
        settings_path: Path = DEFAULT_DIAG_SETTINGS_PATH,
    ) -> None:
        self._on_change = on_change or (lambda: None)
        self._settings_path = Path(settings_path)
        self._saved_iperf_targets: List[str] = self._load_targets()

        self.ping = PingMonitorState()
        self.traceroute = TracerouteState()
        self.speedtest = SpeedTestState()
        self.iperf = IperfState(saved_targets=list(self._saved_iperf_targets))
        self.mtu = MtuTestState()
        self.mtr = MtrMonitorState()
        self.dns = DnsDiagState()

        self._ping_task: Optional[asyncio.Task] = None
        self._mtr_task: Optional[asyncio.Task] = None
        self._iperf_proc: Optional[subprocess.Popen] = None
        self._iperf_proc_lock = threading.Lock()
        self._iperf_mdns = IperfMdnsAdvertiser()

    def _load_targets(self) -> List[str]:
        try:
            if self._settings_path.is_file():
                data = json.loads(self._settings_path.read_text(encoding="utf-8"))
                raw = data.get("iperf_targets", [])
                valid: List[str] = []
                for item in raw:
                    try:
                        t = validate_host_target(str(item))
                        if t not in valid:
                            valid.append(t)
                    except ValueError:
                        continue
                if valid:
                    return valid[:8]
        except Exception:
            pass
        return list(DEFAULT_IPERF_TARGETS)

    def _save_targets(self, targets: List[str]) -> List[str]:
        cleaned: List[str] = []
        for item in targets:
            t = validate_host_target(item)
            if t not in cleaned:
                cleaned.append(t)
        cleaned = cleaned[:8]
        self._saved_iperf_targets = cleaned
        self.iperf.saved_targets = list(cleaned)
        try:
            self._settings_path.parent.mkdir(parents=True, exist_ok=True)
            self._settings_path.write_text(
                json.dumps({"iperf_targets": cleaned}, indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass
        self._on_change()
        return cleaned

    def set_iperf_targets(self, targets: List[str]) -> List[str]:
        return self._save_targets(targets)

    def snapshot(
        self,
        bind_ip: str = "—",
        discovered_iperf: Optional[List[DiscoveredService]] = None,
        iface: str = "",
        speed_mbps: Optional[int] = None,
    ) -> DiagnosticsState:
        stopped_unexpectedly = False
        with self._iperf_proc_lock:
            if self._iperf_proc is not None and self._iperf_proc.poll() is not None:
                self._iperf_proc = None
                self.iperf.server_running = False
                self.iperf.mdns_advertising = False
                self.iperf.mdns_service_name = ""
                stopped_unexpectedly = True
        if stopped_unexpectedly:
            threading.Thread(target=self._iperf_mdns.stop, daemon=True).start()
        self.iperf.server_bind_ip = bind_ip or "—"
        if self._iperf_mdns.active and self.iperf.server_running:
            self._iperf_mdns.update_metadata(
                bind_ip=bind_ip if bind_ip and bind_ip != "—" else "",
                iface=iface,
                speed_mbps=speed_mbps,
            )
        self.iperf.mdns_advertising = bool(self._iperf_mdns.active and self.iperf.server_running)
        self.iperf.mdns_service_name = self._iperf_mdns.service_name if self.iperf.mdns_advertising else ""
        if discovered_iperf is not None:
            own_name = self.iperf.mdns_service_name.lower() if self.iperf.server_running else ""
            own_ip = bind_ip.strip() if (self.iperf.server_running and bind_ip and bind_ip != "—") else ""
            own_port = self.iperf.server_port
            filtered_peers = []
            for s in discovered_iperf:
                if own_name and s.name.strip().lower() == own_name:
                    continue
                if own_ip and s.ip == own_ip and s.port == own_port:
                    continue
                filtered_peers.append(s.model_copy(deep=True))
            self.iperf.discovered_servers = filtered_peers
        return DiagnosticsState(
            ping=self.ping.model_copy(deep=True),
            traceroute=self.traceroute.model_copy(deep=True),
            speedtest=self.speedtest.model_copy(deep=True),
            iperf=self.iperf.model_copy(deep=True),
            mtu=self.mtu.model_copy(deep=True),
            mtr=self.mtr.model_copy(deep=True),
            dns=self.dns.model_copy(deep=True),
        )

    def reset_for_link_change(self, changed_iface: Optional[str] = None) -> None:
        keep_ping = (
            self.ping.running
            and (
                self.ping.iface_mode == "wifi"
                or (
                    changed_iface is not None
                    and self.ping.egress_iface not in ("", "—", changed_iface)
                )
            )
        )
        if not keep_ping:
            self.stop_ping(notify=False)
        keep_mtr = (
            self.mtr.running
            and (
                self.mtr.iface_mode == "wifi"
                or (
                    changed_iface is not None
                    and self.mtr.egress_iface not in ("", "—", changed_iface)
                )
            )
        )
        if not keep_mtr:
            self.stop_mtr(notify=False)
        self.traceroute = TracerouteState()
        self.mtu = MtuTestState()

    def stop_mtr(self, notify: bool = True) -> None:
        if self._mtr_task is not None and not self._mtr_task.done():
            self._mtr_task.cancel()
        self._mtr_task = None
        self.mtr.running = False
        self.mtr.discovering = False
        if notify:
            self._on_change()

    def stop_ping(self, notify: bool = True) -> None:
        if self._ping_task is not None and not self._ping_task.done():
            self._ping_task.cancel()
        self._ping_task = None
        self.ping.running = False
        if notify:
            self._on_change()

    async def start_ping(
        self,
        target: str,
        iface: str,
        demo_mode: bool,
        iface_mode: str = "auto",
        wifi_iface: str = "wlan0",
    ) -> None:
        clean_target = validate_host_target(target)
        self.stop_ping(notify=False)

        norm_mode, eg_if, eg_ip, force_bind, err_msg = await asyncio.to_thread(
            resolve_diag_egress, iface, wifi_iface, iface_mode, clean_target, demo_mode
        )
        if err_msg:
            self.ping = PingMonitorState(
                running=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip="—",
                error=err_msg,
                sent=0,
                received=0,
                loss_percent=0.0,
                samples=[],
            )
            self._on_change()
            return

        ping_iface = eg_if if force_bind else ""

        self.ping = PingMonitorState(
            running=True,
            target=clean_target,
            iface_mode=norm_mode,
            egress_iface=eg_if,
            egress_ip=eg_ip,
            error="",
            sent=0,
            received=0,
            loss_percent=0.0,
            samples=[],
        )
        self._on_change()

        async def _loop() -> None:
            my_task = asyncio.current_task()
            seq = 0
            base_rtt = 0.9 if (clean_target.startswith("10.") or clean_target.startswith("192.168.")) else 13.4
            try:
                while seq < 300 and self.ping.running and self._ping_task is my_task:
                    seq += 1
                    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
                    if demo_mode:
                        await asyncio.sleep(0.05 if seq == 1 else 0.95)
                        # Occasional tiny packet drop ~2% for realism after a few packets
                        if seq > 10 and random.random() < 0.02:
                            rtt = None
                        else:
                            rtt = round(max(0.2, base_rtt + random.uniform(-0.35, 1.4)), 2)
                    else:
                        t0 = time.monotonic()
                        rtt = await asyncio.to_thread(_sync_single_ping, clean_target, ping_iface, 1.0)
                        elapsed = time.monotonic() - t0
                        if elapsed < 1.0:
                            await asyncio.sleep(1.0 - elapsed)

                    if not self.ping.running or self._ping_task is not my_task:
                        break

                    samples = list(self.ping.samples)
                    samples.append(PingSample(seq=seq, ts=ts, rtt_ms=rtt, ok=(rtt is not None)))
                    if len(samples) > 40:
                        samples = samples[-40:]

                    sent = self.ping.sent + 1
                    received = self.ping.received + (1 if rtt is not None else 0)
                    loss_pct = round(((sent - received) / sent) * 100.0, 1)

                    rtts = [s.rtt_ms for s in samples if s.rtt_ms is not None]
                    if rtts:
                        mn = round(min(rtts), 2)
                        mx = round(max(rtts), 2)
                        av = round(sum(rtts) / len(rtts), 2)
                        diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
                        jit = round(sum(diffs) / len(diffs), 2) if diffs else 0.0
                    else:
                        mn = mx = av = jit = None

                    self.ping = PingMonitorState(
                        running=True,
                        target=clean_target,
                        iface_mode=norm_mode,
                        egress_iface=eg_if,
                        egress_ip=eg_ip,
                        error="",
                        sent=sent,
                        received=received,
                        loss_percent=loss_pct,
                        min_ms=mn,
                        avg_ms=av,
                        max_ms=mx,
                        jitter_ms=jit,
                        samples=samples,
                    )
                    self._on_change()
            except asyncio.CancelledError:
                pass
            finally:
                if self._ping_task is my_task:
                    self._ping_task = None
                    self.ping.running = False
                    self._on_change()

        self._ping_task = asyncio.create_task(_loop())

    async def run_traceroute(
        self,
        target: str,
        iface: str,
        demo_mode: bool,
        iface_mode: str = "auto",
        wifi_iface: str = "wlan0",
    ) -> TracerouteState:
        if self.traceroute.running:
            return self.traceroute
        clean_target = validate_host_target(target)
        norm_mode, eg_if, eg_ip, force_bind, err_msg = await asyncio.to_thread(
            resolve_diag_egress, iface, wifi_iface, iface_mode, clean_target, demo_mode
        )
        if err_msg:
            self.traceroute = TracerouteState(
                running=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip="—",
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                error=err_msg,
                hops=[],
            )
            self._on_change()
            return self.traceroute

        self.traceroute = TracerouteState(
            running=True,
            target=clean_target,
            iface_mode=norm_mode,
            egress_iface=eg_if,
            egress_ip=eg_ip,
        )
        self._on_change()

        if demo_mode:
            await asyncio.sleep(0.25)
            hops = [
                TracerouteHop(hop=1, host="172.24.10.1", ip="172.24.10.1", rtt_ms=0.6),
                TracerouteHop(hop=2, host="100.64.0.1", ip="100.64.0.1", rtt_ms=4.3),
                TracerouteHop(hop=3, host="195.66.224.1", ip="195.66.224.1", rtt_ms=9.7),
                TracerouteHop(hop=4, host="*", ip="*", rtt_ms=None, loss=True),
                TracerouteHop(hop=5, host=clean_target, ip=clean_target, rtt_ms=13.4),
            ]
            self.traceroute = TracerouteState(
                running=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip=eg_ip,
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                hops=hops,
            )
            self._on_change()
            return self.traceroute

        def _exec() -> TracerouteState:
            err_detail = ""
            hops: List[TracerouteHop] = []
            if os.name == "nt":
                cmds = [["tracert", "-d", "-h", "15", "-w", "1000", clean_target]]
            else:
                tr_cmd = ["traceroute", "-n"]
                if force_bind and eg_if not in ("", "—"):
                    tr_cmd.extend(["-i", eg_if])
                tr_cmd.extend(["-q", "1", "-w", "2", "-m", "15", clean_target])
                cmds = [tr_cmd]
                if not force_bind:
                    cmds.append(["tracepath", "-n", "-m", "15", clean_target])

            for cmd in cmds:
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=22.0, check=False)
                    out_text = (proc.stdout or "").strip()
                    parsed = parse_traceroute_output(out_text)
                    if parsed:
                        hops = parsed
                        err_detail = ""
                        break
                    err_detail = (proc.stderr or "").strip() or out_text or f"{cmd[0]} returned no hops"
                except FileNotFoundError:
                    err_detail = f"{cmd[0]} not installed"
                    continue
                except subprocess.TimeoutExpired:
                    err_detail = f"{cmd[0]} timed out"
                    break

            return TracerouteState(
                running=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip=eg_ip,
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                error=err_detail if not hops else "",
                hops=hops,
            )

        self.traceroute = await asyncio.to_thread(_exec)
        self._on_change()
        return self.traceroute

    async def start_mtr(
        self,
        target: str,
        iface: str,
        demo_mode: bool,
        iface_mode: str = "auto",
        wifi_iface: str = "wlan0",
    ) -> None:
        clean_target = validate_host_target(target)
        self.stop_mtr(notify=False)

        norm_mode, eg_if, eg_ip, force_bind, err_msg = await asyncio.to_thread(
            resolve_diag_egress, iface, wifi_iface, iface_mode, clean_target, demo_mode
        )
        if err_msg:
            self.mtr = MtrMonitorState(
                running=False,
                discovering=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip="—",
                cycles=0,
                error=err_msg,
                hops=[],
            )
            self._on_change()
            return

        ping_iface = eg_if if force_bind else ""
        self.mtr = MtrMonitorState(
            running=True,
            discovering=True,
            target=clean_target,
            iface_mode=norm_mode,
            egress_iface=eg_if,
            egress_ip=eg_ip,
            cycles=0,
            error="",
            hops=[],
        )
        self._on_change()

        def _discover_hops() -> List[TracerouteHop]:
            if demo_mode:
                return [
                    TracerouteHop(hop=1, host="172.24.10.1", ip="172.24.10.1", rtt_ms=0.6),
                    TracerouteHop(hop=2, host="100.64.0.1", ip="100.64.0.1", rtt_ms=4.3),
                    TracerouteHop(hop=3, host="195.66.224.1", ip="195.66.224.1", rtt_ms=9.7),
                    TracerouteHop(hop=4, host="*", ip="*", rtt_ms=None, loss=True),
                    TracerouteHop(hop=5, host=clean_target, ip=clean_target, rtt_ms=13.4),
                ]
            if os.name == "nt":
                cmds = [["tracert", "-d", "-h", "16", "-w", "900", clean_target]]
            else:
                tr_cmd = ["traceroute", "-n"]
                if force_bind and eg_if not in ("", "—"):
                    tr_cmd.extend(["-i", eg_if])
                tr_cmd.extend(["-q", "1", "-w", "1", "-m", "16", clean_target])
                cmds = [tr_cmd]
                if not force_bind:
                    cmds.append(["tracepath", "-n", "-m", "16", clean_target])

            for cmd in cmds:
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=18.0, check=False)
                    parsed = parse_traceroute_output(proc.stdout or "")
                    if parsed:
                        return parsed
                except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                    continue
            return [TracerouteHop(hop=1, host=clean_target, ip=clean_target, rtt_ms=None, loss=False)]

        async def _loop() -> None:
            my_task = asyncio.current_task()
            try:
                base_hops = await asyncio.to_thread(_discover_hops)
                if not self.mtr.running or self._mtr_task is not my_task:
                    return

                hop_rtts: Dict[int, List[float]] = {h.hop: [] for h in base_hops}
                hop_stats: List[MtrHopStats] = [
                    MtrHopStats(hop=h.hop, ip=h.ip, host=h.host)
                    for h in base_hops
                ]
                self.mtr = MtrMonitorState(
                    running=True,
                    discovering=False,
                    target=clean_target,
                    iface_mode=norm_mode,
                    egress_iface=eg_if,
                    egress_ip=eg_ip,
                    cycles=0,
                    error="",
                    hops=hop_stats,
                )
                self._on_change()

                cycle = 0
                while cycle < 180 and self.mtr.running and self._mtr_task is my_task:
                    cycle += 1
                    t0 = time.monotonic()
                    if demo_mode:
                        await asyncio.sleep(0.05 if cycle == 1 else 0.95)
                        rtts_by_hop: Dict[int, Optional[float]] = {}
                        for h in base_hops:
                            if h.ip == "*":
                                rtts_by_hop[h.hop] = None
                            elif h.rtt_ms is not None:
                                rtts_by_hop[h.hop] = round(max(0.2, h.rtt_ms + random.uniform(-0.4, 1.8)), 2)
                            else:
                                rtts_by_hop[h.hop] = round(max(0.3, 12.0 + random.uniform(-0.5, 2.0)), 2)
                    else:
                        targets = []
                        for h in base_hops:
                            if h.ip == "*":
                                continue
                            try:
                                ipaddress.ip_address(h.ip)
                                targets.append(h.ip)
                            except ValueError:
                                continue

                        def _probe_batch() -> Dict[str, Optional[float]]:
                            if not targets:
                                return {}
                            with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
                                futs = {ip_s: pool.submit(_sync_single_ping, ip_s, ping_iface, 0.9) for ip_s in targets}
                                return {ip_s: fut.result() for ip_s, fut in futs.items()}

                        by_ip = await asyncio.to_thread(_probe_batch)
                        rtts_by_hop = {h.hop: (by_ip.get(h.ip) if h.ip != "*" else None) for h in base_hops}

                    if not self.mtr.running or self._mtr_task is not my_task:
                        break

                    updated: List[MtrHopStats] = []
                    for cur in hop_stats:
                        if cur.ip == "*":
                            updated.append(MtrHopStats(hop=cur.hop, ip="*", host="*", sent=cycle, received=0, loss_percent=100.0))
                            continue
                        rtt = rtts_by_hop.get(cur.hop)
                        sent_n = cur.sent + 1
                        recv_n = cur.received + (1 if rtt is not None else 0)
                        hist = hop_rtts[cur.hop]
                        if rtt is not None:
                            hist.append(rtt)
                            if len(hist) > 60:
                                del hist[:-60]
                        if hist:
                            mn = round(min(hist), 2)
                            mx = round(max(hist), 2)
                            av = round(sum(hist) / len(hist), 2)
                            diffs = [abs(hist[i] - hist[i - 1]) for i in range(1, len(hist))]
                            jit = round(sum(diffs) / len(diffs), 2) if diffs else 0.0
                        else:
                            mn = mx = av = jit = None
                        loss_pct = round(((sent_n - recv_n) / max(1, sent_n)) * 100.0, 1)
                        updated.append(
                            MtrHopStats(
                                hop=cur.hop,
                                ip=cur.ip,
                                host=cur.host,
                                sent=sent_n,
                                received=recv_n,
                                loss_percent=loss_pct,
                                last_ms=rtt if rtt is not None else cur.last_ms,
                                min_ms=mn,
                                avg_ms=av,
                                max_ms=mx,
                                jitter_ms=jit,
                            )
                        )
                    hop_stats = updated
                    self.mtr = MtrMonitorState(
                        running=True,
                        discovering=False,
                        target=clean_target,
                        iface_mode=norm_mode,
                        egress_iface=eg_if,
                        egress_ip=eg_ip,
                        cycles=cycle,
                        error="",
                        hops=hop_stats,
                    )
                    self._on_change()
                    elapsed = time.monotonic() - t0
                    if not demo_mode and elapsed < 1.2:
                        await asyncio.sleep(1.2 - elapsed)
            except asyncio.CancelledError:
                pass
            finally:
                if self._mtr_task is my_task:
                    self._mtr_task = None
                    self.mtr.running = False
                    self.mtr.discovering = False
                    self._on_change()

        self._mtr_task = asyncio.create_task(_loop())

    async def run_dns_lookup(
        self,
        query: str,
        record_type: str,
        iface: str,
        demo_mode: bool,
        iface_mode: str = "auto",
        wifi_iface: str = "wlan0",
        custom_resolver: str = "",
        fallback_dns: str = "—",
    ) -> DnsDiagState:
        norm_mode, eg_if, eg_ip, force_bind, err_msg = await asyncio.to_thread(
            resolve_diag_egress, iface, wifi_iface, iface_mode, "1.1.1.1", demo_mode
        )
        if err_msg:
            self.dns = DnsDiagState(
                running=False,
                query=query,
                record_type=record_type.upper(),
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip="—",
                custom_resolver=custom_resolver.strip(),
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                consistent=False,
                summary=err_msg,
                results=[],
            )
            self._on_change()
            return self.dns

        self.dns = DnsDiagState(
            running=True,
            query=query.strip(),
            record_type=record_type.upper(),
            iface_mode=norm_mode,
            egress_iface=eg_if,
            egress_ip=eg_ip,
            custom_resolver=custom_resolver.strip(),
            summary=f"Querying resolvers via {eg_if}...",
            results=[],
        )
        self._on_change()

        sys_dns = (
            await asyncio.to_thread(_detect_iface_dns, eg_if)
            if (not demo_mode and eg_if not in ("", "—"))
            else fallback_dns
        )
        if sys_dns in ("", "—") and fallback_dns not in ("", "—"):
            sys_dns = fallback_dns
        bind_if = eg_if if force_bind else ""

        qname, norm_type, results, consistent, summary = await asyncio.to_thread(
            run_dns_comparison,
            query,
            record_type,
            sys_dns,
            custom_resolver,
            bind_if,
            demo_mode,
        )
        self.dns = DnsDiagState(
            running=False,
            query=qname,
            record_type=norm_type,
            iface_mode=norm_mode,
            egress_iface=eg_if,
            egress_ip=eg_ip,
            custom_resolver=custom_resolver.strip(),
            completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            consistent=consistent,
            summary=summary,
            results=results,
        )
        self._on_change()
        return self.dns

    async def run_speedtest(
        self,
        eth_iface: str,
        demo_mode: bool,
        iface_mode: str = "auto",
        wifi_iface: str = "wlan0",
    ) -> SpeedTestState:
        if self.speedtest.running:
            return self.speedtest

        norm_mode = iface_mode if iface_mode in ("auto", "eth", "wifi") else "auto"
        if demo_mode or os.name == "nt":
            eg_if = wifi_iface if norm_mode == "wifi" else eth_iface
            eg_ip = "192.0.2.110" if norm_mode == "wifi" else "172.24.10.84"
        elif norm_mode == "eth":
            eg_if = eth_iface
            eg_ip = await asyncio.to_thread(get_iface_ipv4, eth_iface)
        elif norm_mode == "wifi":
            eg_if = wifi_iface
            eg_ip = await asyncio.to_thread(get_iface_ipv4, wifi_iface)
        else:
            eg_if, eg_ip = await asyncio.to_thread(resolve_egress_route, "1.1.1.1")
            if eg_if == "—":
                eg_if = eth_iface

        self.speedtest = SpeedTestState(
            running=True,
            provider="Cloudflare Edge",
            iface_mode=norm_mode,
            egress_iface=eg_if,
            egress_ip=eg_ip,
            status=f"Testing via {eg_if} ({eg_ip})...",
        )
        self._on_change()

        if demo_mode or (norm_mode in ("eth", "wifi") and os.name == "nt"):
            await asyncio.sleep(0.35)
            dl = 148.2 if norm_mode == "wifi" else 421.6
            ul = 62.5 if norm_mode == "wifi" else 112.4
            unloaded = 14.8 if norm_mode == "wifi" else 11.4
            loaded = 26.5 if norm_mode == "wifi" else 18.2
            self.speedtest = SpeedTestState(
                running=False,
                provider="Cloudflare Edge",
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip=eg_ip,
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                download_mbps=dl,
                upload_mbps=ul,
                unloaded_ms=unloaded,
                loaded_ms=loaded,
                bufferbloat_grade=grade_bufferbloat(unloaded, loaded),
                status=f"Completed via {eg_if} ({eg_ip})",
            )
            self._on_change()
            return self.speedtest

        if norm_mode in ("eth", "wifi") and eg_ip in ("—", ""):
            self.speedtest = SpeedTestState(
                running=False,
                provider="Cloudflare Edge",
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip="—",
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                status=f"No IPv4 on {eg_if}",
            )
            self._on_change()
            return self.speedtest

        force_bind = norm_mode in ("eth", "wifi")
        ping_iface = eg_if if force_bind else ""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        def _notify_async() -> None:
            if loop is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(self._on_change)
                except RuntimeError:
                    pass

        def _probe_loaded_pings(stop_ev: threading.Event, out_samples: List[float], lock: threading.Lock) -> None:
            local_count = 0
            while not stop_ev.is_set() and local_count < 14:
                rtt = _sync_single_ping("1.1.1.1", ping_iface, timeout_s=1.0)
                if rtt is not None:
                    with lock:
                        out_samples.append(rtt)
                    local_count += 1
                stop_ev.wait(0.45)

        def _exec() -> SpeedTestState:
            # 1. Unloaded latency baseline (4 quick pings to 1.1.1.1)
            unloaded_samples: List[float] = []
            for _ in range(4):
                r = _sync_single_ping("1.1.1.1", ping_iface, timeout_s=1.0)
                if r is not None:
                    unloaded_samples.append(r)
            unloaded_ms = round(sum(unloaded_samples) / len(unloaded_samples), 1) if unloaded_samples else None

            loaded_samples: List[float] = []
            ping_lock = threading.Lock()
            dl_mbps: Optional[float] = None
            ul_mbps: Optional[float] = None
            ssl_ctx = ssl.create_default_context()
            conn_iface = eg_if if force_bind else None
            conn_src = (eg_ip, 0) if (force_bind and eg_ip not in ("—", "")) else None

            def _open_conn():
                return BoundHTTPSConnection(
                    "speed.cloudflare.com",
                    bind_iface=conn_iface,
                    source_address=conn_src,
                    timeout=12.0,
                    context=ssl_ctx,
                )

            try:
                # 2. Multi-stream sustained download while sampling loaded latency
                dl_lock = threading.Lock()
                dl_total = 0
                dl_steady = 0
                dl_t0 = time.monotonic()
                dl_ramp = dl_t0 + SPEEDTEST_RAMP_S
                dl_deadline = dl_t0 + SPEEDTEST_DL_DURATION_S
                dl_last_ts = dl_t0
                dl_errs: List[str] = []

                def _dl_worker() -> None:
                    nonlocal dl_total, dl_steady, dl_last_ts
                    conn = None
                    try:
                        while time.monotonic() < dl_deadline:
                            try:
                                if conn is None:
                                    conn = _open_conn()
                                conn.request(
                                    "GET",
                                    f"/__down?bytes={SPEEDTEST_DL_CHUNK_BYTES}",
                                    headers={
                                        "User-Agent": "JackTrace/1.0",
                                        "Connection": "keep-alive",
                                    },
                                )
                                resp = conn.getresponse()
                                if getattr(resp, "status", 200) >= 400:
                                    raise RuntimeError(f"HTTP {resp.status} during download")
                                while True:
                                    if time.monotonic() >= dl_deadline:
                                        break
                                    chunk = resp.read(SPEEDTEST_READ_BUF)
                                    if not chunk:
                                        break
                                    now = time.monotonic()
                                    n = len(chunk)
                                    with dl_lock:
                                        dl_total += n
                                        dl_last_ts = now
                                        if now >= dl_ramp:
                                            dl_steady += n
                                    if now >= dl_deadline:
                                        break
                                if getattr(resp, "will_close", False):
                                    conn.close()
                                    conn = None
                            except Exception as exc:
                                if conn is not None:
                                    try:
                                        conn.close()
                                    except Exception:
                                        pass
                                    conn = None
                                with dl_lock:
                                    dl_errs.append(str(exc))
                                if time.monotonic() >= dl_deadline:
                                    break
                                if dl_total == 0:
                                    break
                    finally:
                        if conn is not None:
                            try:
                                conn.close()
                            except Exception:
                                pass

                stop_ev_dl = threading.Event()
                bg_dl = threading.Thread(
                    target=_probe_loaded_pings, args=(stop_ev_dl, loaded_samples, ping_lock), daemon=True
                )
                bg_dl.start()
                dl_threads = [threading.Thread(target=_dl_worker, daemon=True) for _ in range(SPEEDTEST_DL_STREAMS)]
                for t in dl_threads:
                    t.start()
                try:
                    last_push = 0.0
                    while any(t.is_alive() for t in dl_threads):
                        for t in dl_threads:
                            t.join(timeout=0.15)
                        now = time.monotonic()
                        if now - last_push >= 0.6:
                            last_push = now
                            with dl_lock:
                                cur_total = dl_total
                                cur_steady = dl_steady
                                cur_end = dl_last_ts
                            steady_el = cur_end - dl_ramp
                            if cur_steady > 0 and steady_el >= 0.5:
                                live_dl = round((cur_steady * 8) / (steady_el * 1_000_000.0), 1)
                            elif cur_total > 0:
                                live_dl = round((cur_total * 8) / (max(0.05, now - dl_t0) * 1_000_000.0), 1)
                            else:
                                live_dl = None
                            if live_dl is not None:
                                self.speedtest.download_mbps = live_dl
                            self.speedtest.status = f"Downloading ({SPEEDTEST_DL_STREAMS} streams) via {eg_if}..."
                            _notify_async()
                finally:
                    stop_ev_dl.set()
                    bg_dl.join(timeout=1.5)

                if dl_total <= 0:
                    raise RuntimeError(dl_errs[0] if dl_errs else "Download returned 0 bytes")

                steady_el_dl = dl_last_ts - dl_ramp
                if dl_steady > 0 and steady_el_dl >= 0.5:
                    dl_mbps = round((dl_steady * 8) / (steady_el_dl * 1_000_000.0), 1)
                else:
                    dl_mbps = round((dl_total * 8) / (max(0.05, dl_last_ts - dl_t0) * 1_000_000.0), 1)
                self.speedtest.download_mbps = dl_mbps

                # 3. Multi-stream sustained upload with adaptive chunk sizing
                if dl_mbps < 25.0:
                    ul_chunk_bytes = 500_000
                elif dl_mbps < 150.0:
                    ul_chunk_bytes = 2_000_000
                else:
                    ul_chunk_bytes = 5_000_000
                ul_payload = b"\x00" * ul_chunk_bytes
                ul_headers = {
                    "User-Agent": "JackTrace/1.0",
                    "Content-Type": "application/octet-stream",
                    "Connection": "keep-alive",
                }

                ul_lock = threading.Lock()
                ul_segments: List[Tuple[float, float, int]] = []
                ul_acked = 0
                ul_t0 = time.monotonic()
                ul_ramp = ul_t0 + SPEEDTEST_RAMP_S
                ul_deadline = ul_t0 + SPEEDTEST_UL_DURATION_S
                ul_last_ts = ul_t0
                ul_errs: List[str] = []

                def _ul_worker() -> None:
                    nonlocal ul_acked, ul_last_ts
                    conn = None
                    try:
                        while time.monotonic() < ul_deadline:
                            req_start = time.monotonic()
                            try:
                                if conn is None:
                                    conn = _open_conn()
                                conn.request("POST", "/__up", body=ul_payload, headers=ul_headers)
                                resp = conn.getresponse()
                                resp.read()
                                if getattr(resp, "status", 200) >= 400:
                                    raise RuntimeError(f"HTTP {resp.status} during upload")
                                req_end = time.monotonic()
                                with ul_lock:
                                    ul_acked += ul_chunk_bytes
                                    ul_last_ts = max(ul_last_ts, req_end)
                                    ul_segments.append((req_start, req_end, ul_chunk_bytes))
                                if getattr(resp, "will_close", False):
                                    conn.close()
                                    conn = None
                            except Exception as exc:
                                if conn is not None:
                                    try:
                                        conn.close()
                                    except Exception:
                                        pass
                                    conn = None
                                with ul_lock:
                                    ul_errs.append(str(exc))
                                if time.monotonic() >= ul_deadline or ul_acked == 0:
                                    break
                    finally:
                        if conn is not None:
                            try:
                                conn.close()
                            except Exception:
                                pass

                def _calc_ul_mbps(segments: List[Tuple[float, float, int]], acked: int, last_ts: float) -> Optional[float]:
                    if acked <= 0:
                        return None
                    steady_win = last_ts - ul_ramp
                    if steady_win >= 0.5:
                        steady_b = 0.0
                        for seg_s, seg_e, seg_n in segments:
                            dur = max(1e-6, seg_e - seg_s)
                            ov_s = max(seg_s, ul_ramp)
                            ov_e = min(seg_e, last_ts)
                            if ov_e > ov_s:
                                steady_b += seg_n * ((ov_e - ov_s) / dur)
                        if steady_b > 0.0:
                            return round((steady_b * 8) / (steady_win * 1_000_000.0), 1)
                    return round((acked * 8) / (max(0.05, last_ts - ul_t0) * 1_000_000.0), 1)

                stop_ev_ul = threading.Event()
                bg_ul = threading.Thread(
                    target=_probe_loaded_pings, args=(stop_ev_ul, loaded_samples, ping_lock), daemon=True
                )
                bg_ul.start()
                ul_threads = [threading.Thread(target=_ul_worker, daemon=True) for _ in range(SPEEDTEST_UL_STREAMS)]
                for t in ul_threads:
                    t.start()
                try:
                    last_push_ul = 0.0
                    while any(t.is_alive() for t in ul_threads):
                        for t in ul_threads:
                            t.join(timeout=0.15)
                        now = time.monotonic()
                        if now - last_push_ul >= 0.6:
                            last_push_ul = now
                            with ul_lock:
                                live_ul = _calc_ul_mbps(list(ul_segments), ul_acked, ul_last_ts)
                            if live_ul is not None:
                                self.speedtest.upload_mbps = live_ul
                            self.speedtest.status = f"Uploading ({SPEEDTEST_UL_STREAMS} streams) via {eg_if}..."
                            _notify_async()
                finally:
                    stop_ev_ul.set()
                    bg_ul.join(timeout=1.5)

                if ul_acked <= 0:
                    raise RuntimeError(ul_errs[0] if ul_errs else "Upload acknowledged 0 bytes")

                ul_mbps = _calc_ul_mbps(ul_segments, ul_acked, ul_last_ts)

                with ping_lock:
                    loaded_snapshot = list(loaded_samples)
                loaded_ms = round(sum(loaded_snapshot) / len(loaded_snapshot), 1) if loaded_snapshot else unloaded_ms
                grade = grade_bufferbloat(unloaded_ms, loaded_ms)
                return SpeedTestState(
                    running=False,
                    provider="Cloudflare Edge",
                    iface_mode=norm_mode,
                    egress_iface=eg_if,
                    egress_ip=eg_ip,
                    completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                    download_mbps=dl_mbps,
                    upload_mbps=ul_mbps,
                    unloaded_ms=unloaded_ms,
                    loaded_ms=loaded_ms,
                    bufferbloat_grade=grade,
                    status=f"Completed via {eg_if} ({eg_ip})",
                )
            except Exception as exc:
                with ping_lock:
                    loaded_snapshot = list(loaded_samples)
                loaded_ms = round(sum(loaded_snapshot) / len(loaded_snapshot), 1) if loaded_snapshot else None
                return SpeedTestState(
                    running=False,
                    provider="Cloudflare Edge",
                    iface_mode=norm_mode,
                    egress_iface=eg_if,
                    egress_ip=eg_ip,
                    completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                    download_mbps=dl_mbps,
                    upload_mbps=ul_mbps,
                    unloaded_ms=unloaded_ms,
                    loaded_ms=loaded_ms,
                    bufferbloat_grade=grade_bufferbloat(unloaded_ms, loaded_ms),
                    status=f"Error ({eg_if}): {str(exc)[:54]}",
                )

        self.speedtest = await asyncio.to_thread(_exec)
        self._on_change()
        return self.speedtest

    @staticmethod
    def _should_bind_iperf_source(target: str, bind_ip: str, subnet_cidr: str) -> bool:
        """Bind iperf3 client to wired source IP when target lies on the wired test subnet."""
        if not bind_ip or bind_ip == "—" or not subnet_cidr or "/" not in subnet_cidr:
            return False
        try:
            net = ipaddress.ip_network(subnet_cidr, strict=False)
            tgt_ip = ipaddress.ip_address(target)
            src_ip = ipaddress.ip_address(bind_ip)
            return tgt_ip.version == 4 and src_ip.version == 4 and tgt_ip in net and src_ip in net
        except ValueError:
            return False

    async def run_iperf_client(
        self,
        target: str,
        duration_sec: int,
        demo_mode: bool,
        port: int = 5201,
        bind_ip: str = "",
        subnet_cidr: str = "",
        mode: str = "upload",
        streams: int = 4,
        udp_bitrate_mbps: int = 100,
    ) -> IperfState:
        if self.iperf.client_running:
            return self.iperf
        clean_target = validate_host_target(target)
        dur = max(2, min(int(duration_sec), 20))
        clean_port = max(1, min(int(port or 5201), 65535))
        norm_mode = mode if mode in ("upload", "download", "bidir", "udp") else "upload"
        norm_streams = max(1, min(int(streams or 4), 8))
        norm_udp_bw = max(1, min(int(udp_bitrate_mbps or 100), 2500))
        disp_target = f"{clean_target}:{clean_port}" if clean_port != 5201 else clean_target
        mode_tag = {
            "upload": f"TX -P {norm_streams}",
            "download": f"RX -R -P {norm_streams}",
            "bidir": f"BIDIR -P {norm_streams}",
            "udp": f"UDP {norm_udp_bw}M",
        }[norm_mode]

        self.iperf.client_running = True
        self.iperf.target = disp_target
        self.iperf.mode = norm_mode
        self.iperf.streams = norm_streams
        self.iperf.udp_bitrate_mbps = norm_udp_bw
        self.iperf.jitter_ms = None
        self.iperf.lost_packets = None
        self.iperf.lost_percent = None
        self.iperf.status = f"Testing {disp_target} ({mode_tag}, {dur}s)..."
        self.iperf.error = ""
        self._on_change()

        if demo_mode:
            await asyncio.sleep(0.3)
            self.iperf.client_running = False
            self.iperf.completed_at = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
            if norm_mode == "upload":
                self.iperf.tx_mbps = 938.4
                self.iperf.rx_mbps = None
                self.iperf.retransmits = 0
                self.iperf.status = f"PASS TX {self.iperf.tx_mbps} Mbps (-P {norm_streams})"
            elif norm_mode == "download":
                self.iperf.tx_mbps = None
                self.iperf.rx_mbps = 941.2
                self.iperf.retransmits = 0
                self.iperf.status = f"PASS RX {self.iperf.rx_mbps} Mbps (-R -P {norm_streams})"
            elif norm_mode == "bidir":
                self.iperf.tx_mbps = 918.7
                self.iperf.rx_mbps = 924.5
                self.iperf.retransmits = 2
                self.iperf.status = f"PASS Bidir TX {self.iperf.tx_mbps} / RX {self.iperf.rx_mbps} Mbps"
            else:
                self.iperf.tx_mbps = float(norm_udp_bw)
                self.iperf.rx_mbps = None
                self.iperf.retransmits = None
                self.iperf.jitter_ms = 0.08
                self.iperf.lost_packets = 0
                self.iperf.lost_percent = 0.0
                self.iperf.status = f"PASS UDP {self.iperf.tx_mbps} Mbps • 0.08ms jitter • 0.0% loss"
            self._on_change()
            return self.iperf

        use_bind = self._should_bind_iperf_source(clean_target, bind_ip, subnet_cidr)

        def _exec() -> Tuple[Dict[str, Any], str]:
            try:
                cmd = ["iperf3", "-J", "-c", clean_target, "-p", str(clean_port), "-t", str(dur), "--connect-timeout", "3000"]
                if norm_mode == "udp":
                    cmd.extend(["-u", "-b", f"{norm_udp_bw}M"])
                else:
                    if norm_streams > 1:
                        cmd.extend(["-P", str(norm_streams)])
                    if norm_mode == "download":
                        cmd.append("-R")
                    elif norm_mode == "bidir":
                        cmd.append("--bidir")
                if use_bind:
                    cmd.extend(["-B", bind_ip.strip()])
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=dur + 12,
                    check=False,
                )
                if proc.stdout:
                    try:
                        data = json.loads(proc.stdout)
                        if "error" in data:
                            return {}, str(data["error"])
                        return parse_iperf3_result(proc.stdout, mode=norm_mode), ""
                    except json.JSONDecodeError:
                        pass
                err = proc.stderr.strip() or f"iperf3 failed (exit {proc.returncode})"
                return {}, err
            except FileNotFoundError:
                return {}, "iperf3 not installed — run sudo bash scripts/setup_pi.sh"
            except subprocess.TimeoutExpired:
                return {}, "iperf3 connection timed out"

        parsed, err = await asyncio.to_thread(_exec)
        self.iperf.client_running = False
        self.iperf.completed_at = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
        self.iperf.tx_mbps = parsed.get("tx_mbps")
        self.iperf.rx_mbps = parsed.get("rx_mbps")
        self.iperf.retransmits = parsed.get("retransmits")
        self.iperf.jitter_ms = parsed.get("jitter_ms")
        self.iperf.lost_packets = parsed.get("lost_packets")
        self.iperf.lost_percent = parsed.get("lost_percent")
        self.iperf.error = err
        if err:
            self.iperf.status = f"Error: {err[:48]}"
        elif norm_mode == "udp":
            self.iperf.status = f"UDP {self.iperf.tx_mbps} Mbps • {self.iperf.jitter_ms or 0}ms • {self.iperf.lost_percent or 0}% loss"
        elif norm_mode == "download":
            self.iperf.status = f"Completed RX {self.iperf.rx_mbps} Mbps (-R -P {norm_streams})"
        elif norm_mode == "bidir":
            self.iperf.status = f"Completed TX {self.iperf.tx_mbps} / RX {self.iperf.rx_mbps} Mbps (--bidir)"
        else:
            self.iperf.status = f"Completed TX {self.iperf.tx_mbps} Mbps (-P {norm_streams})"
        self._on_change()
        return self.iperf

    def toggle_iperf_server(
        self,
        enable: bool,
        bind_ip: str,
        demo_mode: bool,
        hostname: str = "jacktrace",
        iface: str = "eth0",
        speed_mbps: Optional[int] = None,
        advertise_mdns: bool = True,
    ) -> IperfState:
        self.iperf.server_bind_ip = bind_ip or "—"
        if demo_mode:
            self.iperf.server_running = enable
            self.iperf.error = ""
            if enable and advertise_mdns:
                _ok, svc_name = self._iperf_mdns.start(
                    hostname=hostname,
                    bind_ip=bind_ip,
                    port=self.iperf.server_port,
                    iface=iface,
                    speed_mbps=speed_mbps,
                    demo_mode=True,
                )
                self.iperf.mdns_advertising = True
                self.iperf.mdns_service_name = svc_name
                self.iperf.status = f"Demo iperf3 Server (:5201 • mDNS {svc_name})"
            else:
                self._iperf_mdns.stop()
                self.iperf.mdns_advertising = False
                self.iperf.mdns_service_name = ""
                self.iperf.status = "Demo iperf3 Server Listening (:5201)" if enable else "Ready"
            self._on_change()
            return self.iperf

        with self._iperf_proc_lock:
            self._iperf_mdns.stop()
            self.iperf.mdns_advertising = False
            self.iperf.mdns_service_name = ""
            if self._iperf_proc is not None:
                try:
                    self._iperf_proc.terminate()
                    self._iperf_proc.wait(timeout=2.0)
                except Exception:
                    try:
                        self._iperf_proc.kill()
                    except Exception:
                        pass
                self._iperf_proc = None

            if enable:
                try:
                    server_cmd = ["iperf3", "-s", "-p", str(self.iperf.server_port)]
                    if bind_ip and bind_ip != "—":
                        try:
                            b_ip = ipaddress.ip_address(bind_ip.strip())
                            if b_ip.version == 4 and not b_ip.is_loopback and not b_ip.is_unspecified:
                                server_cmd.extend(["-B", str(b_ip)])
                        except ValueError:
                            pass
                    proc = subprocess.Popen(
                        server_cmd,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    time.sleep(0.15)
                    if proc.poll() is not None:
                        self._iperf_proc = None
                        self.iperf.server_running = False
                        self.iperf.error = f"iperf3 server exited immediately (port {self.iperf.server_port} in use?)"
                        self.iperf.status = "Server Failed"
                    else:
                        self._iperf_proc = proc
                        self.iperf.server_running = True
                        self.iperf.error = ""
                        if advertise_mdns:
                            _ok, svc_name = self._iperf_mdns.start(
                                hostname=hostname,
                                bind_ip=bind_ip,
                                port=self.iperf.server_port,
                                iface=iface,
                                speed_mbps=speed_mbps,
                                demo_mode=False,
                            )
                            self.iperf.mdns_advertising = True
                            self.iperf.mdns_service_name = svc_name
                            self.iperf.status = f"Server listening :5201 (mDNS {svc_name})"
                        else:
                            self.iperf.status = "Server listening on :5201"
                except FileNotFoundError:
                    self.iperf.server_running = False
                    self.iperf.error = "iperf3 not installed — run sudo bash scripts/setup_pi.sh"
                    self.iperf.status = "iperf3 Missing"
            else:
                self.iperf.server_running = False
                self.iperf.status = "Server Stopped"

        self._on_change()
        return self.iperf

    async def run_mtu_test(
        self,
        target: str,
        iface: str,
        demo_mode: bool,
        iface_mode: str = "auto",
        wifi_iface: str = "wlan0",
    ) -> MtuTestState:
        if self.mtu.running:
            return self.mtu
        clean_target = validate_host_target(target)
        norm_mode, eg_if, eg_ip, force_bind, err_msg = await asyncio.to_thread(
            resolve_diag_egress, iface, wifi_iface, iface_mode, clean_target, demo_mode
        )
        if err_msg:
            self.mtu = MtuTestState(
                running=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip="—",
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                max_mtu=None,
                jumbo_supported=False,
                status=err_msg,
            )
            self._on_change()
            return self.mtu

        ping_iface = eg_if if force_bind else ""

        self.mtu = MtuTestState(
            running=True,
            target=clean_target,
            iface_mode=norm_mode,
            egress_iface=eg_if,
            egress_ip=eg_ip,
            status=f"Probing PMTU to {clean_target}...",
        )
        self._on_change()

        if demo_mode:
            await asyncio.sleep(0.2)
            self.mtu = MtuTestState(
                running=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip=eg_ip,
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                max_mtu=1500,
                jumbo_supported=False,
                status="1500 B Standard Ethernet Clean (Jumbo blocked)",
            )
            self._on_change()
            return self.mtu

        def _exec() -> MtuTestState:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
            if _sync_df_ping(clean_target, ping_iface, 8972):
                return MtuTestState(
                    running=False,
                    target=clean_target,
                    iface_mode=norm_mode,
                    egress_iface=eg_if,
                    egress_ip=eg_ip,
                    completed_at=ts,
                    max_mtu=9000,
                    jumbo_supported=True,
                    status="9000 B Jumbo Frames Supported",
                )
            if _sync_df_ping(clean_target, ping_iface, 1472):
                return MtuTestState(
                    running=False,
                    target=clean_target,
                    iface_mode=norm_mode,
                    egress_iface=eg_if,
                    egress_ip=eg_ip,
                    completed_at=ts,
                    max_mtu=1500,
                    jumbo_supported=False,
                    status="1500 B Standard Ethernet Clean",
                )

            # Binary search between 548 (576 MTU) and 1471
            low, high = 548, 1471
            best = 0
            while low <= high:
                mid = (low + high) // 2
                if _sync_df_ping(clean_target, ping_iface, mid):
                    best = mid
                    low = mid + 1
                else:
                    high = mid - 1

            if best == 0:
                return MtuTestState(
                    running=False,
                    target=clean_target,
                    iface_mode=norm_mode,
                    egress_iface=eg_if,
                    egress_ip=eg_ip,
                    completed_at=ts,
                    max_mtu=None,
                    jumbo_supported=False,
                    status=f"No DF ICMP reply from {clean_target}",
                )
            mtu_val = best + 28
            return MtuTestState(
                running=False,
                target=clean_target,
                iface_mode=norm_mode,
                egress_iface=eg_if,
                egress_ip=eg_ip,
                completed_at=ts,
                max_mtu=mtu_val,
                jumbo_supported=False,
                status=f"Fragmented path: Max MTU {mtu_val} B (PPPoE/VPN overhead)",
            )

        self.mtu = await asyncio.to_thread(_exec)
        self._on_change()
        return self.mtu

    def shutdown(self) -> None:
        self.stop_ping(notify=False)
        self.stop_mtr(notify=False)
        self._iperf_mdns.stop()
        with self._iperf_proc_lock:
            if self._iperf_proc is not None:
                try:
                    self._iperf_proc.terminate()
                    self._iperf_proc.wait(timeout=1.5)
                except Exception:
                    try:
                        self._iperf_proc.kill()
                    except Exception:
                        pass
                self._iperf_proc = None
