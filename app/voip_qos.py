"""VoIP / Real-Time Media & QoS Readiness (MOS, Jitter, DSCP echo & SIP ALG probe)."""

from __future__ import annotations

import asyncio
import os
import re
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Callable, List, Optional, Tuple

from .diagnostics import _sync_single_ping, validate_host_target
from .models import DscpProbeResult, SipAlgResult, VoipQosState

QOS_ECHO_PORT = 5064
QOS_MAGIC = b"JTQOS1:"
_IP_RECVTOS = getattr(socket, "IP_RECVTOS", 13)
_IP_TOS = getattr(socket, "IP_TOS", 1)
_DSCP_CLASSES = (
    ("EF (Voice)", 46),
    ("AF41 (Video)", 34),
    ("BE (Best Effort)", 0),
)


def compute_e_model_mos(
    rtt_ms: Optional[float],
    jitter_ms: Optional[float],
    loss_pct: float,
) -> Tuple[float, float, str]:
    """Compute ITU-T G.107 simplified E-Model (R-factor, MOS 1.0–4.5, Grade)."""
    if rtt_ms is None and loss_pct >= 100.0:
        return 0.0, 1.0, "POOR"
    eff_rtt = max(0.0, float(rtt_ms or 0.0))
    eff_jit = max(0.0, float(jitter_ms or 0.0))
    eff_loss = max(0.0, min(100.0, float(loss_pct)))

    # Effective one-way mouth-to-ear delay (ms)
    d = (eff_rtt / 2.0) + (eff_jit * 2.0) + 20.0
    if d < 160.0:
        id_val = d / 40.0
    else:
        id_val = 4.0 + (d - 160.0) / 10.0

    # Equipment impairment (G.711-equivalent baseline + packet loss sensitivity)
    ie_eff = eff_loss * 2.5
    r_factor = max(0.0, min(100.0, 93.2 - id_val - ie_eff))
    if r_factor < 0.0:
        mos = 1.0
    elif r_factor > 100.0:
        mos = 4.5
    else:
        mos = 1.0 + 0.035 * r_factor + r_factor * (r_factor - 60.0) * (100.0 - r_factor) * 7e-6
    mos = round(max(1.0, min(4.5, mos)), 2)
    r_out = round(r_factor, 1)

    if mos >= 4.2:
        grade = "EXCELLENT"
    elif mos >= 3.8:
        grade = "GOOD"
    elif mos >= 3.4:
        grade = "FAIR"
    else:
        grade = "POOR"
    return r_out, mos, grade


def _bind_iface(sock: socket.socket, iface: Optional[str]) -> None:
    if not iface or os.name == "nt" or not hasattr(socket, "SO_BINDTODEVICE"):
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode("ascii") + b"\x00")
    except OSError:
        pass


def _probe_sip_alg_sync(target: str, port: int = 5060, iface: Optional[str] = None) -> SipAlgResult:
    """Send a safe, non-registering SIP OPTIONS datagram to inspect reachability and ALG rewriting."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.2)
    try:
        _bind_iface(sock, iface)
        sock.connect((target, port))
        local_ip, local_port = sock.getsockname()
        call_id = f"jt-{int(time.time() * 1000)}@{local_ip}"
        req = (
            f"OPTIONS sip:{target}:{port} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch=z9hG4bKjt{int(time.time())};rport\r\n"
            f"From: <sip:jacktrace@{local_ip}>;tag=jt1\r\n"
            f"To: <sip:{target}>\r\n"
            f"Call-ID: {call_id}\r\n"
            f"CSeq: 1 OPTIONS\r\n"
            f"Max-Forwards: 70\r\n"
            f"Content-Length: 0\r\n\r\n"
        ).encode("ascii", errors="ignore")
        t0 = time.monotonic()
        sock.send(req)
        data = sock.recv(2048).decode("utf-8", errors="ignore")
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        m_via = re.search(r"^Via:.*$", data, re.IGNORECASE | re.MULTILINE)
        alg_flag: Optional[bool] = False
        detail = f"SIP reply received in {rtt_ms}ms (no Via rewrite)"
        if m_via:
            via_line = m_via.group(0)
            m_rec = re.search(r"received=([0-9.]+)", via_line, re.IGNORECASE)
            if m_rec and m_rec.group(1) != local_ip:
                alg_flag = True
                detail = f"NAT/ALG Via rewrite detected ({local_ip} -> {m_rec.group(1)})"
        return SipAlgResult(
            tested=True,
            target=target,
            port=port,
            reachable=True,
            rtt_ms=rtt_ms,
            alg_detected=alg_flag,
            detail=detail,
        )
    except OSError:
        return SipAlgResult(
            tested=True,
            target=target,
            port=port,
            reachable=False,
            alg_detected=None,
            detail=f"No SIP OPTIONS response from {target}:{port}",
        )
    finally:
        sock.close()


class _QosEchoResponder:
    """Lightweight UDP :5064 echo responder reading IP_TOS/DSCP via recvmsg ancillary data."""

    def __init__(self, port: int = QOS_ECHO_PORT) -> None:
        self.port = port
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.running = False

    def start(self, demo_mode: bool) -> None:
        if self.running:
            return
        if demo_mode:
            self.running = True
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.5)
        try:
            sock.setsockopt(socket.IPPROTO_IP, _IP_RECVTOS, 1)
        except OSError:
            pass
        sock.bind(("0.0.0.0", self.port))
        self._sock = sock
        self._stop.clear()
        self.running = True
        self._thread = threading.Thread(target=self._loop, name="jacktrace-qos-echo", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        sock = self._sock
        while sock and not self._stop.is_set():
            try:
                if hasattr(sock, "recvmsg"):
                    data, ancdata, _flags, addr = sock.recvmsg(512, 128)
                    rx_dscp = -1
                    for lvl, typ, cdata in ancdata:
                        if lvl == socket.IPPROTO_IP and cdata:
                            rx_dscp = int(cdata[0]) >> 2
                            break
                else:
                    data, addr = sock.recvfrom(512)
                    rx_dscp = -1
                if not data.startswith(QOS_MAGIC):
                    continue
                parts = data.split(b":")
                seq = parts[1] if len(parts) > 1 else b"0"
                reply = QOS_MAGIC + b"ACK:" + seq + b":" + str(rx_dscp).encode("ascii")
                sock.sendto(reply, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self) -> None:
        self._stop.set()
        self.running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=0.8)
        self._thread = None


class VoipQosManager:
    def __init__(self, on_change: Optional[Callable[[], None]] = None) -> None:
        self._on_change = on_change or (lambda: None)
        self._responder = _QosEchoResponder(QOS_ECHO_PORT)
        self.state = VoipQosState()

    def toggle_responder(self, enable: bool, demo_mode: bool) -> VoipQosState:
        if enable:
            self._responder.start(demo_mode=demo_mode)
        else:
            self._responder.stop()
        self.state.responder_running = self._responder.running
        self.state.status = (
            f"QoS Echo Responder listening on UDP :{QOS_ECHO_PORT}"
            if self._responder.running
            else "Ready"
        )
        self._on_change()
        return self.snapshot()

    def _run_udp_echo_burst_sync(
        self,
        target: str,
        count: int,
        interval_ms: int,
        iface: Optional[str],
    ) -> Optional[Tuple[int, int, int, Optional[float], Optional[float], Optional[float], List[DscpProbeResult]]]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.6)
        try:
            _bind_iface(sock, iface)
            # Quick 2-probe discovery against peer UDP :5064
            alive = False
            for p_idx in range(2):
                sock.sendto(QOS_MAGIC + str(p_idx).encode("ascii"), (target, QOS_ECHO_PORT))
                try:
                    resp, _ = sock.recvfrom(256)
                    if resp.startswith(QOS_MAGIC + b"ACK:"):
                        alive = True
                        break
                except OSError:
                    continue
            if not alive:
                return None

            sock.settimeout(0.8)
            rtts: List[float] = []
            jitters: List[float] = []
            rfc_jitter = 0.0
            last_rtt: Optional[float] = None
            highest_seq = -1
            ooo = 0
            received = 0
            interval_s = max(0.01, interval_ms / 1000.0)
            for seq in range(1, count + 1):
                t0 = time.monotonic()
                sock.sendto(QOS_MAGIC + str(seq).encode("ascii"), (target, QOS_ECHO_PORT))
                try:
                    resp, _ = sock.recvfrom(256)
                    if resp.startswith(QOS_MAGIC + b"ACK:"):
                        rtt = (time.monotonic() - t0) * 1000.0
                        rtts.append(rtt)
                        received += 1
                        parts = resp.decode("ascii", errors="ignore").split(":")
                        r_seq = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else seq
                        if r_seq < highest_seq:
                            ooo += 1
                        else:
                            highest_seq = r_seq
                        if last_rtt is not None:
                            d = abs(rtt - last_rtt)
                            rfc_jitter += (d - rfc_jitter) / 16.0
                            jitters.append(rfc_jitter)
                        last_rtt = rtt
                except OSError:
                    pass
                elapsed = time.monotonic() - t0
                if elapsed < interval_s:
                    time.sleep(interval_s - elapsed)

            dscp_results: List[DscpProbeResult] = []
            for label, dscp in _DSCP_CLASSES:
                tos = dscp << 2
                try:
                    sock.setsockopt(socket.IPPROTO_IP, _IP_TOS, tos)
                except OSError:
                    pass
                sock.sendto(QOS_MAGIC + b"999", (target, QOS_ECHO_PORT))
                try:
                    resp, _ = sock.recvfrom(256)
                    parts = resp.decode("ascii", errors="ignore").split(":")
                    echoed = int(parts[3]) if len(parts) > 3 and parts[3].lstrip("-").isdigit() else -1
                    if echoed < 0:
                        dscp_results.append(DscpProbeResult(name=label, dscp_value=dscp, sent_tos=tos, status="UNVERIFIED", detail="Peer did not expose IP_RECVTOS"))
                    elif echoed == dscp:
                        dscp_results.append(DscpProbeResult(name=label, dscp_value=dscp, sent_tos=tos, echoed_dscp=echoed, status="PRESERVED", detail=f"DSCP {dscp} intact end-to-end"))
                    elif echoed == 0 and dscp != 0:
                        dscp_results.append(DscpProbeResult(name=label, dscp_value=dscp, sent_tos=tos, echoed_dscp=echoed, status="BLEACHED", detail=f"Remarked {dscp} -> 0 (BE)"))
                    else:
                        dscp_results.append(DscpProbeResult(name=label, dscp_value=dscp, sent_tos=tos, echoed_dscp=echoed, status="REMARKED", detail=f"Remarked {dscp} -> {echoed}"))
                except OSError:
                    dscp_results.append(DscpProbeResult(name=label, dscp_value=dscp, sent_tos=tos, status="FAILED", detail="Echo timed out"))

            avg_rtt = round(sum(rtts) / len(rtts), 1) if rtts else None
            jit_val = round(rfc_jitter, 2) if rtts else None
            max_jit = round(max(jitters), 2) if jitters else jit_val
            return count, received, ooo, avg_rtt, jit_val, max_jit, dscp_results
        finally:
            sock.close()

    async def run_test(
        self,
        target: str,
        sip_target: str = "",
        packet_count: int = 50,
        interval_ms: int = 20,
        iface: Optional[str] = None,
        demo_mode: bool = False,
    ) -> VoipQosState:
        clean_tgt = validate_host_target(target)
        clean_sip = validate_host_target(sip_target) if sip_target.strip() else clean_tgt
        cnt = max(5, min(200, int(packet_count)))
        intv = max(10, min(200, int(interval_ms)))

        self.state = self.state.model_copy(
            update={
                "running": True,
                "target": clean_tgt,
                "sip_target": clean_sip,
                "packet_count": cnt,
                "interval_ms": intv,
                "status": f"Running VoIP/QoS burst to {clean_tgt}...",
                "error": "",
            }
        )
        self._on_change()

        try:
            if demo_mode:
                await asyncio.sleep(0.35)
                r_fac, mos, grade = compute_e_model_mos(14.2, 1.8, 0.0)
                self.state = VoipQosState(
                    running=False,
                    responder_running=self._responder.running,
                    responder_port=QOS_ECHO_PORT,
                    target=clean_tgt,
                    sip_target=clean_sip,
                    packet_count=cnt,
                    interval_ms=intv,
                    completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                    mode="demo",
                    sent=cnt,
                    received=cnt,
                    loss_percent=0.0,
                    out_of_order_count=0,
                    avg_rtt_ms=14.2,
                    jitter_ms=1.8,
                    max_jitter_ms=3.4,
                    r_factor=r_fac,
                    mos_score=mos,
                    grade=grade,
                    dscp_results=[
                        DscpProbeResult(name="EF (Voice)", dscp_value=46, sent_tos=184, echoed_dscp=46, status="PRESERVED", detail="DSCP 46 intact end-to-end"),
                        DscpProbeResult(name="AF41 (Video)", dscp_value=34, sent_tos=136, echoed_dscp=0, status="BLEACHED", detail="Remarked 34 -> 0 (BE)"),
                        DscpProbeResult(name="BE (Best Effort)", dscp_value=0, sent_tos=0, echoed_dscp=0, status="PRESERVED", detail="DSCP 0 intact end-to-end"),
                    ],
                    sip_alg=SipAlgResult(
                        tested=True,
                        target=clean_sip,
                        port=5060,
                        reachable=True,
                        rtt_ms=8.4,
                        alg_detected=False,
                        detail="SIP OPTIONS 200 OK (8.4ms) — no Via ALG rewrite",
                    ),
                    status="Complete (Demo)",
                )
                return self.snapshot()

            # 1. Try UDP :5064 QoS Echo Responder first
            udp_res = await asyncio.to_thread(self._run_udp_echo_burst_sync, clean_tgt, cnt, intv, iface)
            if udp_res is not None:
                sent, recv, ooo, avg_rtt, jit, max_jit, dscp_res = udp_res
                mode = "udp_echo"
            else:
                # 2. ICMP fallback for jitter/loss/MOS
                icmp_cnt = min(cnt, 30)

                def _icmp_burst():
                    rtts: List[float] = []
                    jitters: List[float] = []
                    rj = 0.0
                    last: Optional[float] = None
                    for _ in range(icmp_cnt):
                        t0 = time.monotonic()
                        ms = _sync_single_ping(clean_tgt, iface)
                        if ms is not None:
                            rtts.append(ms)
                            if last is not None:
                                rj += (abs(ms - last) - rj) / 16.0
                                jitters.append(rj)
                            last = ms
                        el = time.monotonic() - t0
                        if el < (intv / 1000.0):
                            time.sleep((intv / 1000.0) - el)
                    avg_v = round(sum(rtts) / len(rtts), 1) if rtts else None
                    jv = round(rj, 2) if rtts else None
                    mj = round(max(jitters), 2) if jitters else jv
                    return icmp_cnt, len(rtts), 0, avg_v, jv, mj

                sent, recv, ooo, avg_rtt, jit, max_jit = await asyncio.to_thread(_icmp_burst)
                mode = "icmp_fallback"
                dscp_res = [
                    DscpProbeResult(
                        name=label,
                        dscp_value=dscp,
                        sent_tos=dscp << 2,
                        status="UNVERIFIED",
                        detail="Start JackTrace QoS Responder (:5064) on peer to verify DSCP",
                    )
                    for label, dscp in _DSCP_CLASSES
                ]

            loss_pct = round(100.0 * (sent - recv) / max(1, sent), 1)
            r_fac, mos, grade = compute_e_model_mos(avg_rtt, jit, loss_pct)
            sip_res = await asyncio.to_thread(_probe_sip_alg_sync, clean_sip, 5060, iface)

            self.state = VoipQosState(
                running=False,
                responder_running=self._responder.running,
                responder_port=QOS_ECHO_PORT,
                target=clean_tgt,
                sip_target=clean_sip,
                packet_count=sent,
                interval_ms=intv,
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                mode=mode,
                sent=sent,
                received=recv,
                loss_percent=loss_pct,
                out_of_order_count=ooo,
                avg_rtt_ms=avg_rtt,
                jitter_ms=jit,
                max_jitter_ms=max_jit,
                r_factor=r_fac,
                mos_score=mos,
                grade=grade,
                dscp_results=dscp_res,
                sip_alg=sip_res,
                status=f"Complete ({'UDP Echo' if mode == 'udp_echo' else 'ICMP Fallback'})",
            )
            return self.snapshot()
        finally:
            self.state.running = False
            self._on_change()

    def snapshot(self) -> VoipQosState:
        self.state.responder_running = self._responder.running
        return self.state.model_copy(deep=True)

    def shutdown(self) -> None:
        self._responder.stop()
