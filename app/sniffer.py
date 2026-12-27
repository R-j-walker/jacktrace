import ctypes
import os
import platform
import socket
import struct
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Sequence, Set, Tuple

from .pentest_sniffer import PassiveExposureMonitor

SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
PACKET_AUXDATA = 8
TP_STATUS_VLAN_VALID = 1 << 4
TP_STATUS_VLAN_TPID_VALID = 1 << 6
SO_ATTACH_FILTER = 26
SO_DETACH_FILTER = 27
SKF_AD_VLAN_TAG_PRESENT_OFFSET = 0xFFFFF030  # SKF_AD_OFF (-0x1000) + SKF_AD_VLAN_TAG_PRESENT (48)
MAX_CONTINUOUS_PCAP_BYTES = 100 * 1024 * 1024

# Classic BPF opcodes (linux/filter.h)
_BPF_LD_W_ABS = 0x20
_BPF_LD_H_ABS = 0x28
_BPF_LD_B_ABS = 0x30
_BPF_LD_H_IND = 0x48
_BPF_LDX_B_MSH = 0xB1
_BPF_JMP_JA = 0x05
_BPF_JMP_JEQ_K = 0x15
_BPF_JMP_JSET_K = 0x45
_BPF_RET_K = 0x06

_IDLE_BPF_UDP_PORTS = (67, 68, 137, 161, 162, 5060, 5353, 5355)
_IDLE_BPF_TCP_PORTS = (21, 23, 25, 80, 110, 139, 143, 445, 587, 1883, 5060, 8000, 8080, 8081, 8888)


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.c_void_p),
    ]


class _BpfAsm:
    """Minimal label-resolving classic BPF assembler (forward jumps only)."""

    def __init__(self) -> None:
        self._ops: List[Tuple[int, Any, Any, int]] = []
        self._labels: Dict[str, int] = {}

    def label(self, name: str) -> None:
        self._labels[name] = len(self._ops)

    def emit(self, code: int, jt: Any = 0, jf: Any = 0, k: int = 0) -> None:
        self._ops.append((code, jt, jf, k))

    def jcmp(self, code: int, k: int, jt: Any = 0, jf: Any = 0) -> None:
        self._ops.append((code, jt, jf, k))

    def match_ports_abs_or_ind(
        self,
        ind: bool,
        sport_off: int,
        dport_off: int,
        ports: Sequence[int],
        accept_lbl: str,
        drop_lbl: str,
    ) -> None:
        ld_op = _BPF_LD_H_IND if ind else _BPF_LD_H_ABS
        self.emit(ld_op, 0, 0, sport_off)
        for p in ports:
            self.jcmp(_BPF_JMP_JEQ_K, p, jt=accept_lbl, jf=0)
        self.emit(ld_op, 0, 0, dport_off)
        for p in ports:
            self.jcmp(_BPF_JMP_JEQ_K, p, jt=accept_lbl, jf=0)
        self.emit(_BPF_JMP_JA, 0, 0, 0)
        # Replace final JA with jump to drop_lbl via k field
        self._ops[-1] = (_BPF_JMP_JA, drop_lbl, None, 0)

    def build(self) -> List[Tuple[int, int, int, int]]:
        out: List[Tuple[int, int, int, int]] = []
        for idx, (code, jt, jf, k) in enumerate(self._ops):
            if code == _BPF_JMP_JA and isinstance(jt, str):
                target = self._labels[jt]
                off = target - idx - 1
                if off < 0:
                    raise ValueError(f"Backward BPF jump to {jt}")
                out.append((code, 0, 0, off))
                continue
            jt_off = (self._labels[jt] - idx - 1) if isinstance(jt, str) else int(jt)
            jf_off = (self._labels[jf] - idx - 1) if isinstance(jf, str) else int(jf)
            if jt_off < 0 or jt_off > 255 or jf_off < 0 or jf_off > 255:
                raise ValueError(f"BPF branch offset out of range at {idx}: jt={jt_off}, jf={jf_off}")
            out.append((code, jt_off, jf_off, k))
        return out


def build_idle_bpf_program() -> List[Tuple[int, int, int, int]]:
    """
    Build Linux cBPF filter for idle sniffer mode (when PCAP recording is inactive).
    Accepts broadcast/multicast, kernel VLAN-tagged frames, non-IP L2 control frames
    (ARP/LLDP/CDP/STP/EAPOL), IPv6 ICMPv6, and monitored cleartext/exposure L4 ports;
    drops bulk unicast traffic (iPerf3, HTTPS, SSH) in kernel space.
    """
    a = _BpfAsm()
    # 1. Accept any multicast/broadcast Ethernet frame (dst_mac[0] & 0x01)
    a.emit(_BPF_LD_B_ABS, 0, 0, 0)
    a.jcmp(_BPF_JMP_JSET_K, 0x01, jt="accept", jf=0)

    # 2. Accept kernel-offloaded VLAN frames (802.1Q / 802.1ad)
    a.emit(_BPF_LD_W_ABS, 0, 0, SKF_AD_VLAN_TAG_PRESENT_OFFSET)
    a.jcmp(_BPF_JMP_JEQ_K, 0, jt=0, jf="accept")

    # 3. Inspect EtherType
    a.emit(_BPF_LD_H_ABS, 0, 0, 12)
    a.jcmp(_BPF_JMP_JEQ_K, 0x8100, jt="accept", jf=0)
    a.jcmp(_BPF_JMP_JEQ_K, 0x88A8, jt="accept", jf=0)
    a.jcmp(_BPF_JMP_JEQ_K, 0x9100, jt="accept", jf=0)
    a.jcmp(_BPF_JMP_JEQ_K, 0x0800, jt="ipv4", jf=0)
    a.jcmp(_BPF_JMP_JEQ_K, 0x86DD, jt="ipv6", jf="accept")

    # IPv4 (EtherType 0x0800)
    a.label("ipv4")
    a.emit(_BPF_LD_H_ABS, 0, 0, 20)
    a.jcmp(_BPF_JMP_JSET_K, 0x1FFF, jt="drop", jf=0)
    a.emit(_BPF_LD_B_ABS, 0, 0, 23)
    a.jcmp(_BPF_JMP_JEQ_K, 17, jt="ipv4_udp", jf=0)
    a.jcmp(_BPF_JMP_JEQ_K, 6, jt="ipv4_tcp", jf="drop")

    a.label("ipv4_udp")
    a.emit(_BPF_LDX_B_MSH, 0, 0, 14)
    a.match_ports_abs_or_ind(True, 14, 16, _IDLE_BPF_UDP_PORTS, "accept", "drop")

    a.label("ipv4_tcp")
    a.emit(_BPF_LDX_B_MSH, 0, 0, 14)
    a.match_ports_abs_or_ind(True, 14, 16, _IDLE_BPF_TCP_PORTS, "accept", "drop")

    # IPv6 (EtherType 0x86DD)
    a.label("ipv6")
    a.emit(_BPF_LD_B_ABS, 0, 0, 20)
    a.jcmp(_BPF_JMP_JEQ_K, 58, jt="accept", jf=0)
    a.jcmp(_BPF_JMP_JEQ_K, 17, jt="ipv6_udp", jf=0)
    a.jcmp(_BPF_JMP_JEQ_K, 6, jt="ipv6_tcp", jf="drop")

    a.label("ipv6_udp")
    a.match_ports_abs_or_ind(False, 54, 56, _IDLE_BPF_UDP_PORTS, "accept", "drop")

    a.label("ipv6_tcp")
    a.match_ports_abs_or_ind(False, 54, 56, _IDLE_BPF_TCP_PORTS, "accept", "drop")

    a.label("accept")
    a.emit(_BPF_RET_K, 0, 0, 65535)

    a.label("drop")
    a.emit(_BPF_RET_K, 0, 0, 0)
    return a.build()


_IDLE_BPF_INSNS = build_idle_bpf_program()


def attach_idle_bpf(sock: Optional[socket.socket]) -> bool:
    """Attach the idle kernel BPF filter to an AF_PACKET socket on Linux."""
    if sock is None or platform.system() != "Linux":
        return False
    try:
        arr = (_SockFilter * len(_IDLE_BPF_INSNS))(
            *(_SockFilter(code=c, jt=jt, jf=jf, k=k) for c, jt, jf, k in _IDLE_BPF_INSNS)
        )
        fprog = _SockFprog(len=len(_IDLE_BPF_INSNS), filter=ctypes.cast(arr, ctypes.c_void_p))
        sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(fprog))
        return True
    except OSError:
        return False


def detach_bpf(sock: Optional[socket.socket]) -> bool:
    """Remove any attached kernel BPF filter from a socket so full PCAP capture receives all frames."""
    if sock is None or platform.system() != "Linux":
        return False
    try:
        sock.setsockopt(socket.SOL_SOCKET, SO_DETACH_FILTER, 0)
        return True
    except OSError:
        return False

PCAP_FILTER_PRESETS: Dict[str, str] = {
    "all": "Full Capture",
    "l2_control": "L2 Control",
    "dhcp_arp_dns": "DHCP / ARP / DNS",
    "icmp_tcp_syn": "ICMP / TCP SYN",
}


def matches_pcap_filter(frame: bytes, preset: str) -> bool:
    """Evaluate a pure-Python BPF-equivalent preset filter on an Ethernet frame."""
    norm = preset if preset in PCAP_FILTER_PRESETS else "all"
    if norm == "all":
        return True
    if len(frame) < 14:
        return False

    dst_mac = frame[0:6]
    eth_type = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    while eth_type in (0x8100, 0x88A8, 0x9100) and len(frame) >= offset + 4:
        _tci, eth_type = struct.unpack("!HH", frame[offset : offset + 4])
        offset += 4

    if norm == "l2_control":
        if eth_type in (0x88CC, 0x888E, 0x0806):
            return True
        if dst_mac in (
            b"\x01\x80\xc2\x00\x00\x00",
            b"\x01\x00\x0c\xcc\xcc\xcd",
            b"\x01\x00\x0c\xcc\xcc\xcc",
        ):
            return True
        return False

    # Unwrap IPv4 / IPv6 transport info
    l4_proto: Optional[int] = None
    l4_offset = offset
    if eth_type == 0x0800 and len(frame) >= offset + 20:
        ihl = (frame[offset] & 0x0F) * 4
        if ihl >= 20 and len(frame) >= offset + ihl:
            l4_proto = frame[offset + 9]
            l4_offset = offset + ihl
    elif eth_type == 0x86DD and len(frame) >= offset + 40:
        l4_proto = frame[offset + 6]
        l4_offset = offset + 40

    if norm == "dhcp_arp_dns":
        if eth_type == 0x0806:
            return True
        if l4_proto in (6, 17) and len(frame) >= l4_offset + 4:
            sport, dport = struct.unpack("!HH", frame[l4_offset : l4_offset + 4])
            if l4_proto == 17 and ({sport, dport} & {53, 67, 68, 546, 547}):
                return True
            if l4_proto == 6 and (sport == 53 or dport == 53):
                return True
        return False

    if norm == "icmp_tcp_syn":
        if l4_proto in (1, 58):
            return True
        if l4_proto == 6 and len(frame) >= l4_offset + 14:
            tcp_flags = frame[l4_offset + 13]
            if tcp_flags & 0x02:
                return True
        return False

    return True


def prune_pcap_directory(
    directory: Path,
    max_files: int = 20,
    max_total_bytes: int = 150 * 1024 * 1024,
    keep_path: Optional[str] = None,
) -> int:
    """Prune oldest jacktrace_*.pcap files to keep directory within count & byte caps."""
    if not directory.is_dir():
        return 0
    keep_resolved = str(Path(keep_path).resolve()) if keep_path else ""
    entries: List[Tuple[float, int, Path]] = []
    for p in directory.glob("jacktrace_*.pcap"):
        try:
            if keep_resolved and str(p.resolve()) == keep_resolved:
                continue
            st = p.stat()
            entries.append((st.st_mtime, st.st_size, p))
        except OSError:
            continue

    entries.sort(key=lambda item: item[0])  # oldest first
    total_bytes = sum(item[1] for item in entries)
    count = len(entries)
    removed = 0
    for _mtime, sz, p in entries:
        if count <= max_files and total_bytes <= max_total_bytes:
            break
        try:
            p.unlink()
            count -= 1
            total_bytes -= sz
            removed += 1
        except OSError:
            continue
    return removed


def extract_auxdata_vlan(ancdata: Any) -> Optional[Tuple[int, int]]:
    """Extract (tpid, vlan_tci) from Linux AF_PACKET PACKET_AUXDATA cmsg ancillary data."""
    for lvl, ctype, cdata in ancdata or ():
        if lvl == SOL_PACKET and ctype == PACKET_AUXDATA and len(cdata) >= 20:
            status, _ln, _netoff, _mac, vlan_tci, vlan_tpid = struct.unpack("=IIIIHH", cdata[:20])
            if status & TP_STATUS_VLAN_VALID:
                tpid = vlan_tpid if (status & TP_STATUS_VLAN_TPID_VALID and vlan_tpid) else 0x8100
                return tpid, vlan_tci
    return None


def reinsert_vlan_tag(frame: bytes, tpid: int, vlan_tci: int) -> bytes:
    """Reinsert kernel-stripped 802.1Q/802.1ad tag header after src MAC."""
    if len(frame) < 14:
        return frame
    return frame[:12] + struct.pack("!HH", tpid, vlan_tci) + frame[12:]


class PassiveL2Sniffer:
    """
    Lightweight pure-Python AF_PACKET listener on Linux.
    Passively observes Ethernet frames on the test port to detect:
      1. Tagged 802.1Q / 802.1ad VLAN IDs
      2. 802.1X EAPOL authentication challenges (0x888e)
      3. Direct LLDP (0x88cc) and Cisco CDP (SNAP 0x2000) frames
      4. Passive ARP spoofing / duplicate IPv4 MAC conflicts (0x0806)
      5. On-demand standard libpcap (.pcap) packet capture
    """

    def __init__(self, iface: str):
        self.iface = iface
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._tagged_vlans: Set[int] = set()
        self._eapol_seen: bool = False
        self._raw_neighbor: Dict[str, Any] = {}

        # Phase 2: Passive ARP guard
        self._arp_frames_checked: int = 0
        self._arp_ip_macs: Dict[str, Set[str]] = {}

        # P4: Passive continuous DHCP / Rogue-DHCP & DORA timing
        self._passive_dhcp_servers: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._dhcp_xid_ts: Dict[int, float] = {}
        self._last_dora_ms: Optional[float] = None

        # Milestone 3: Deep L2 forensics (STP/RSTP, Broadcast/Multicast PPS, IPv6 RA)
        self._bcast_ts: Deque[float] = deque(maxlen=5000)
        self._mcast_ts: Deque[float] = deque(maxlen=5000)
        self._stp_info: Dict[str, Any] = {}
        self._ipv6_ra: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._exposure = PassiveExposureMonitor()

        # Phase 2: On-demand PCAP writer
        self._sock: Optional[socket.socket] = None
        self._pcap_active: bool = False
        self._pcap_path: Optional[str] = None
        self._pcap_end_mono: float = 0.0
        self._pcap_continuous: bool = False
        self._pcap_packets: int = 0
        self._pcap_bytes: int = 0
        self._pcap_completed_at: Optional[str] = None
        self._pcap_filter_preset: str = "all"
        self._pcap_fh = None

    def start(self) -> None:
        if platform.system() != "Linux" or not hasattr(socket, "AF_PACKET"):
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="l2-sniffer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=1.0)
        with self._lock:
            self._close_pcap_locked()

    def reset_session(self) -> None:
        with self._lock:
            self._tagged_vlans.clear()
            self._eapol_seen = False
            self._raw_neighbor.clear()
            self._arp_frames_checked = 0
            self._arp_ip_macs.clear()
            self._passive_dhcp_servers.clear()
            self._dhcp_xid_ts.clear()
            self._last_dora_ms = None
            self._bcast_ts.clear()
            self._mcast_ts.clear()
            self._stp_info.clear()
            self._ipv6_ra.clear()
        self._exposure.reset()

    def clear_exposure(self) -> None:
        self._exposure.reset()

    def start_pcap_capture(
        self,
        out_path: str,
        duration_sec: float = 15.0,
        filter_preset: str = "all",
    ) -> None:
        out_dir = Path(out_path).parent
        out_dir.mkdir(parents=True, exist_ok=True)
        prune_pcap_directory(out_dir, keep_path=out_path)
        norm_preset = filter_preset if filter_preset in PCAP_FILTER_PRESETS else "all"
        with self._lock:
            self._close_pcap_locked()
            if os.name != "nt":
                fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                fh = os.fdopen(fd, "wb")
            else:
                fh = open(out_path, "wb")
            # Standard libpcap global header (magic, v2.4, tz=0, sigfigs=0, snaplen=65535, Ethernet=1)
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            fh.flush()
            self._pcap_fh = fh
            self._pcap_active = True
            self._pcap_path = out_path
            self._pcap_packets = 0
            self._pcap_bytes = 24
            self._pcap_completed_at = None
            self._pcap_filter_preset = norm_preset
            self._pcap_continuous = duration_sec <= 0
            self._pcap_end_mono = float("inf") if self._pcap_continuous else (time.monotonic() + duration_sec)
            detach_bpf(self._sock)

    def stop_pcap_capture(self) -> None:
        with self._lock:
            self._close_pcap_locked()

    def _close_pcap_locked(self) -> None:
        self._pcap_continuous = False
        was_active = self._pcap_active or (self._pcap_fh is not None)
        self._pcap_active = False
        if self._pcap_fh is not None:
            try:
                self._pcap_fh.flush()
                self._pcap_fh.close()
            except OSError:
                pass
            self._pcap_fh = None
            self._pcap_completed_at = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
        if was_active and not self._stop_event.is_set():
            attach_idle_bpf(self._sock)

    def pcap_status(self) -> dict:
        with self._lock:
            if (
                self._pcap_fh is not None
                and not self._pcap_continuous
                and time.monotonic() >= self._pcap_end_mono
            ):
                self._close_pcap_locked()
            return {
                "capturing": self._pcap_fh is not None,
                "continuous": self._pcap_continuous,
                "filename": os.path.basename(self._pcap_path) if self._pcap_path else "—",
                "path": self._pcap_path,
                "packets_captured": self._pcap_packets,
                "size_bytes": self._pcap_bytes,
                "completed_at": self._pcap_completed_at,
                "filter_preset": self._pcap_filter_preset,
                "filter_label": PCAP_FILTER_PRESETS.get(self._pcap_filter_preset, "Full Capture"),
            }

    def snapshot(self) -> dict:
        with self._lock:
            if (
                self._pcap_fh is not None
                and not self._pcap_continuous
                and time.monotonic() >= self._pcap_end_mono
            ):
                self._close_pcap_locked()

            cutoff = time.monotonic() - 10.0
            while self._bcast_ts and self._bcast_ts[0] < cutoff:
                self._bcast_ts.popleft()
            while self._mcast_ts and self._mcast_ts[0] < cutoff:
                self._mcast_ts.popleft()

            bcast_pps = round(len(self._bcast_ts) / 10.0, 1)
            mcast_pps = round(len(self._mcast_ts) / 10.0, 1)

            conflicts: List[str] = []
            for ip_s, macs in sorted(self._arp_ip_macs.items()):
                if len(macs) > 1:
                    conflicts.append(f"{ip_s} claimed by {', '.join(sorted(macs))}")

            dhcp_offers = [dict(v) for v in self._passive_dhcp_servers.values()]
            dora_ms = self._last_dora_ms

            return {
                "tagged_vlans": sorted(self._tagged_vlans),
                "eapol_seen": self._eapol_seen,
                "raw_neighbor": dict(self._raw_neighbor),
                "arp_frames_checked": self._arp_frames_checked,
                "arp_conflicts": conflicts,
                "passive_dhcp_offers": dhcp_offers,
                "passive_dora_ms": dora_ms,
                "bcast_pps": bcast_pps,
                "mcast_pps": mcast_pps,
                "storm_detected": bcast_pps >= 100.0,
                "stp": dict(self._stp_info),
                "ipv6_ra_senders": list(self._ipv6_ra.values()),
                "exposure": self._exposure.snapshot(),
            }

    def _run(self) -> None:
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            try:
                sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
            except OSError:
                pass
            sock.bind((self.iface, 0))
            sock.settimeout(0.5)
        except OSError:
            return

        with self._lock:
            self._sock = sock
            if not self._pcap_active:
                attach_idle_bpf(sock)

        try:
            with sock:
                while not self._stop_event.is_set():
                    try:
                        frame, ancdata, _flags, addr = sock.recvmsg(9216, 1024)
                    except socket.timeout:
                        # Check pcap expiry even if quiet
                        if self._pcap_active:
                            with self._lock:
                                if (
                                    self._pcap_fh is not None
                                    and not self._pcap_continuous
                                    and time.monotonic() >= self._pcap_end_mono
                                ):
                                    self._close_pcap_locked()
                        continue
                    except OSError:
                        break

                    vlan_meta = extract_auxdata_vlan(ancdata)
                    if vlan_meta is not None:
                        frame = reinsert_vlan_tag(frame, vlan_meta[0], vlan_meta[1])

                    # Record to active PCAP (only acquire lock when PCAP capture is active)
                    if self._pcap_active:
                        self._record_pcap_frame(frame)

                    # Record outgoing DHCPDISCOVER XIDs for passive DORA timing before ignoring our own TX frames
                    if len(addr) >= 3 and addr[2] == 4:
                        self._record_outgoing_dhcp_discover(frame)
                        continue
                    self._inspect_frame(frame)
        finally:
            with self._lock:
                if self._sock is sock:
                    self._sock = None

    def _record_pcap_frame(self, frame: bytes) -> None:
        with self._lock:
            if self._pcap_fh is None:
                return
            if not matches_pcap_filter(frame, self._pcap_filter_preset):
                return
            if (not self._pcap_continuous and time.monotonic() >= self._pcap_end_mono) or (
                self._pcap_bytes >= MAX_CONTINUOUS_PCAP_BYTES
            ):
                self._close_pcap_locked()
                return
            now = time.time()
            sec = int(now)
            usec = int((now - sec) * 1_000_000)
            incl = len(frame)
            hdr = struct.pack("<IIII", sec, usec, incl, incl)
            try:
                self._pcap_fh.write(hdr)
                self._pcap_fh.write(frame)
                self._pcap_packets += 1
                self._pcap_bytes += 16 + incl
            except OSError:
                self._close_pcap_locked()

    def _record_outgoing_dhcp_discover(self, frame: bytes) -> None:
        if len(frame) < 14 + 20 + 8 + 240:
            return
        eth_type = struct.unpack("!H", frame[12:14])[0]
        off = 14
        while eth_type in (0x8100, 0x88A8, 0x9100) and len(frame) >= off + 4:
            _tci, eth_type = struct.unpack("!HH", frame[off : off + 4])
            off += 4
        if eth_type != 0x0800 or len(frame) < off + 20 + 8 + 240:
            return
        if frame[off + 9] != 17:
            return
        src_mac_str = ":".join(f"{b:02X}" for b in frame[6:12])
        pkt = parse_dhcp_packet_summary(frame[off:], src_mac_str)
        if pkt and pkt["msg_type"] == 1:
            now_pc = time.perf_counter()
            with self._lock:
                if len(self._dhcp_xid_ts) >= 64:
                    oldest = min(self._dhcp_xid_ts, key=self._dhcp_xid_ts.get)
                    self._dhcp_xid_ts.pop(oldest, None)
                self._dhcp_xid_ts[pkt["xid"]] = now_pc

    def _inspect_frame(self, frame: bytes) -> None:
        if len(frame) < 14:
            return

        dst_mac = frame[0:6]
        src_mac = frame[6:12]
        eth_type_or_len = struct.unpack("!H", frame[12:14])[0]
        offset = 14

        if dst_mac[0] & 0x01:
            now_m = time.monotonic()
            with self._lock:
                cutoff = now_m - 10.0
                while self._bcast_ts and self._bcast_ts[0] < cutoff:
                    self._bcast_ts.popleft()
                while self._mcast_ts and self._mcast_ts[0] < cutoff:
                    self._mcast_ts.popleft()
                if dst_mac == b"\xff\xff\xff\xff\xff\xff":
                    self._bcast_ts.append(now_m)
                else:
                    self._mcast_ts.append(now_m)

        # Check 802.1Q / 802.1ad VLAN tags
        while eth_type_or_len in (0x8100, 0x88A8, 0x9100) and len(frame) >= offset + 4:
            tci, inner_proto = struct.unpack("!HH", frame[offset : offset + 4])
            vid = tci & 0x0FFF
            if 1 <= vid <= 4094:
                with self._lock:
                    self._tagged_vlans.add(vid)
            eth_type_or_len = inner_proto
            offset += 4

        # Check ARP (0x0806)
        if eth_type_or_len == 0x0806 and len(frame) >= offset + 28:
            arp_pkt = frame[offset : offset + 28]
            htype, ptype, hlen, plen, _oper = struct.unpack("!HHBBH", arp_pkt[:8])
            if htype == 1 and ptype == 0x0800 and hlen == 6 and plen == 4:
                sha = ":".join(f"{b:02X}" for b in arp_pkt[8:14])
                spa = socket.inet_ntoa(arp_pkt[14:18])
                with self._lock:
                    self._arp_frames_checked += 1
                    if spa != "0.0.0.0" and not spa.startswith("169.254."):
                        if spa in self._arp_ip_macs or len(self._arp_ip_macs) < 2048:
                            s_set = self._arp_ip_macs.setdefault(spa, set())
                            if len(s_set) < 6:
                                s_set.add(sha)
            return

        # Check IPv4 (0x0800) for passive exposure, DHCP / Rogue DHCP & DORA timing
        if eth_type_or_len == 0x0800 and len(frame) >= offset + 20:
            ipv4_slice = frame[offset:]
            self._exposure.inspect_ipv4(ipv4_slice, src_mac)
            src_mac_str = ":".join(f"{b:02X}" for b in src_mac)
            dhcp_pkt = parse_dhcp_packet_summary(ipv4_slice, src_mac_str)
            if dhcp_pkt:
                mtype = dhcp_pkt["msg_type"]
                xid = dhcp_pkt["xid"]
                now_pc = time.perf_counter()
                with self._lock:
                    if mtype == 1:  # DHCPDISCOVER
                        if len(self._dhcp_xid_ts) >= 64:
                            oldest = min(self._dhcp_xid_ts, key=self._dhcp_xid_ts.get)
                            self._dhcp_xid_ts.pop(oldest, None)
                        self._dhcp_xid_ts[xid] = now_pc
                    elif mtype in (2, 5):  # DHCPOFFER or DHCPACK
                        key = (dhcp_pkt["server_ip"], dhcp_pkt["server_mac"])
                        if key in self._passive_dhcp_servers or len(self._passive_dhcp_servers) < 32:
                            self._passive_dhcp_servers[key] = dhcp_pkt
                        if mtype == 5 and xid in self._dhcp_xid_ts:
                            dora_ms = round((now_pc - self._dhcp_xid_ts[xid]) * 1000.0, 1)
                            if 0.0 < dora_ms < 30000.0:
                                self._last_dora_ms = dora_ms
            return

        # Check IPv6 Router Advertisement (ICMPv6 Type 134) & UDP/TCP exposure
        if eth_type_or_len == 0x86DD and len(frame) >= offset + 40:
            next_hdr = frame[offset + 6]
            if next_hdr == 58 and len(frame) >= offset + 48:
                icmp = frame[offset + 40 :]
                if len(icmp) >= 8 and icmp[0] == 134:
                    lifetime_s = struct.unpack("!H", icmp[6:8])[0]
                    src_mac_str = ":".join(f"{b:02X}" for b in src_mac)
                    src_ipv6_str = socket.inet_ntop(socket.AF_INET6, frame[offset + 8 : offset + 24])
                    key = (src_mac_str, src_ipv6_str)
                    with self._lock:
                        if key in self._ipv6_ra or len(self._ipv6_ra) < 256:
                            prev = self._ipv6_ra.get(key)
                            cnt = (int(prev["count"]) + 1) if prev else 1
                            self._ipv6_ra[key] = {
                                "src_mac": src_mac_str,
                                "src_ipv6": src_ipv6_str,
                                "router_lifetime_s": lifetime_s,
                                "count": cnt,
                            }
            elif next_hdr in (6, 17):
                self._exposure.inspect_ipv6(frame[offset:], src_mac)
            return

        # Check 802.1X EAPOL (0x888E)
        if eth_type_or_len == 0x888E:
            with self._lock:
                self._eapol_seen = True
            return

        # Check LLDP (EtherType 0x88CC)
        if eth_type_or_len == 0x88CC:
            self._parse_lldp(frame[offset:], src_mac)
            return

        # Check STP / RSTP / PVST+ BPDUs over 802.3 LLC (42 42 03)
        if dst_mac in (b"\x01\x80\xc2\x00\x00\x00", b"\x01\x00\x0c\xcc\xcc\xcd") and eth_type_or_len <= 1500:
            if len(frame) >= offset + 3 + 35 and frame[offset : offset + 3] == b"\x42\x42\x03":
                self._parse_stp_bpdu(frame[offset + 3 :])
                return

        # Check Cisco CDP over 802.3 LLC/SNAP
        if dst_mac == b"\x01\x00\x0c\xcc\xcc\xcc" and eth_type_or_len <= 1500:
            if len(frame) >= offset + 8:
                llc_snap = frame[offset : offset + 8]
                if llc_snap == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
                    self._parse_cdp(frame[offset + 8 :], src_mac)

    def _parse_stp_bpdu(self, payload: bytes) -> None:
        if len(payload) < 35:
            return
        proto_id, version, bpdu_type = struct.unpack("!HBB", payload[0:4])
        if proto_id != 0 or bpdu_type not in (0x00, 0x02):
            return
        root_id_hi = struct.unpack("!H", payload[5:7])[0]
        root_priority = root_id_hi & 0xF000
        root_mac = ":".join(f"{b:02X}" for b in payload[7:13])
        root_path_cost = struct.unpack("!I", payload[13:17])[0]
        bridge_mac = ":".join(f"{b:02X}" for b in payload[19:25])
        port_raw = struct.unpack("!H", payload[25:27])[0]
        port_id = f"0x{port_raw:04X} (#{port_raw & 0x0FFF})"
        protocol = "RSTP" if version >= 2 else "STP"

        with self._lock:
            cnt = int(self._stp_info.get("bpdu_count", 0)) + 1
            self._stp_info = {
                "detected": True,
                "protocol": protocol,
                "root_priority": root_priority,
                "root_mac": root_mac,
                "root_path_cost": root_path_cost,
                "bridge_mac": bridge_mac,
                "port_id": port_id,
                "bpdu_count": cnt,
            }

    def _parse_lldp(self, payload: bytes, src_mac: bytes) -> None:
        idx = 0
        info: Dict[str, str] = {
            "protocol": "LLDP",
            "chassis_mac": ":".join(f"{b:02X}" for b in src_mac),
        }
        while idx + 2 <= len(payload):
            header = struct.unpack("!H", payload[idx : idx + 2])[0]
            tlv_type = (header >> 9) & 0x7F
            tlv_len = header & 0x01FF
            idx += 2
            if tlv_type == 0 or idx + tlv_len > len(payload):
                break
            val = payload[idx : idx + tlv_len]
            idx += tlv_len

            if tlv_type == 1 and len(val) >= 2 and val[0] == 4:
                info["chassis_mac"] = ":".join(f"{b:02X}" for b in val[1:7])
            elif tlv_type == 2 and len(val) >= 2:
                sub = val[0]
                if sub in (1, 2, 5, 7):
                    info["port_id"] = val[1:].decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 4:
                info["port_descr"] = val.decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 5:
                info["switch_name"] = val.decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 6:
                info["raw_descr"] = val.decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 8 and len(val) >= 6 and val[1] == 1:
                info["mgmt_ip"] = socket.inet_ntoa(val[2:6])
            elif tlv_type == 127 and len(val) >= 6:
                oui = val[0:3]
                sub = val[3]
                if oui == b"\x00\x80\xc2" and sub == 1 and len(val) >= 6:
                    pvid = struct.unpack("!H", val[4:6])[0]
                    if 1 <= pvid <= 4094:
                        info["native_vlan"] = str(pvid)
                elif oui == b"\x00\x12\x0f" and sub == 2 and len(val) >= 7:
                    poe_parsed = parse_lldp_dot3_poe_tlv(val)
                    if poe_parsed:
                        info["poe"] = poe_parsed

        if info.get("switch_name") or info.get("port_id"):
            with self._lock:
                self._raw_neighbor.update(info)

    def _parse_cdp(self, payload: bytes, src_mac: bytes) -> None:
        if len(payload) < 4:
            return
        idx = 4
        info: Dict[str, str] = {
            "protocol": "CDP",
            "chassis_mac": ":".join(f"{b:02X}" for b in src_mac),
        }
        while idx + 4 <= len(payload):
            tlv_type, tlv_len = struct.unpack("!HH", payload[idx : idx + 4])
            if tlv_len < 4 or idx + tlv_len > len(payload):
                break
            val = payload[idx + 4 : idx + tlv_len]
            idx += tlv_len

            if tlv_type == 0x0001:
                info["switch_name"] = val.decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 0x0002 and len(val) >= 13:
                addr_len = struct.unpack("!H", val[7:9])[0]
                if addr_len == 4 and len(val) >= 13:
                    info["mgmt_ip"] = socket.inet_ntoa(val[9:13])
            elif tlv_type == 0x0003:
                info["port_id"] = val.decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 0x0005:
                info["raw_descr"] = val.decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 0x0006:
                info["model"] = val.decode("utf-8", errors="ignore").strip("\x00 ")[:256]
            elif tlv_type == 0x000A and len(val) == 2:
                pvid = struct.unpack("!H", val)[0]
                if 1 <= pvid <= 4094:
                    info["native_vlan"] = str(pvid)
            elif tlv_type == 0x000E and len(val) >= 3:
                vvid = struct.unpack("!H", val[1:3])[0]
                if 1 <= vvid <= 4094:
                    info["voice_vlan"] = str(vvid)

        if info.get("switch_name") or info.get("port_id"):
            with self._lock:
                self._raw_neighbor.update(info)


_DHCP_MAGIC = b"\x63\x82\x53\x63"


def parse_lldp_dot3_poe_tlv(val: bytes) -> Optional[Dict[str, Any]]:
    """Decode IEEE 802.3 Org-Specific Power-via-MDI LLDP TLV (OUI 00:12:0f, subtype 2).

    Supports 7-byte (802.3af), 12-byte (802.3at PoE+), and 29-byte (802.3bt PoE++ Type 3/4) TLVs.
    """
    if len(val) < 7 or val[0:3] != b"\x00\x12\x0f" or val[3] != 2:
        return None
    mdi_cap = val[4]
    supported = bool(mdi_cap & 0x02)
    enabled = bool(mdi_cap & 0x04)
    pairs_code = val[5]
    cls_raw = val[6]
    # IEEE 802.3 stores class as (class + 1) in legacy 802.3af/at byte 6: e.g. 5 -> class-4
    legacy_cls = max(0, cls_raw - 1) if cls_raw >= 1 else 0
    power_class = f"class-{legacy_cls}" if cls_raw >= 1 else "—"
    power_pairs = "signal" if pairs_code == 1 else ("spare" if pairs_code == 2 else "4-pair")

    req_w: Optional[float] = None
    alloc_w: Optional[float] = None
    pse_max_w: Optional[float] = None
    four_pair = False
    bt_class: Optional[int] = None
    is_type2 = False

    if len(val) >= 12:
        ts_byte = val[7]
        type_bits = (ts_byte >> 6) & 0x03
        is_type2 = type_bits in (0, 1)  # 00=Type 2 PSE, 01=Type 2 PD
        req_raw = struct.unpack("!H", val[8:10])[0]
        alloc_raw = struct.unpack("!H", val[10:12])[0]
        if req_raw > 0:
            req_w = round(req_raw / 10.0, 1)
        if alloc_raw > 0:
            alloc_w = round(alloc_raw / 10.0, 1)

    if len(val) >= 29:
        req_a = struct.unpack("!H", val[12:14])[0]
        req_b = struct.unpack("!H", val[14:16])[0]
        alloc_a = struct.unpack("!H", val[16:18])[0]
        alloc_b = struct.unpack("!H", val[18:20])[0]
        pwr_status = struct.unpack("!H", val[20:22])[0]
        pse_max_raw = struct.unpack("!H", val[23:25])[0]

        cls_nibble = pwr_status & 0x0F
        if 1 <= cls_nibble <= 8:
            bt_class = cls_nibble
            power_class = f"class-{cls_nibble}"
        pair_stat = (pwr_status >> 8) & 0x03
        if (alloc_a > 0 and alloc_b > 0) or pair_stat == 3 or (bt_class is not None and bt_class >= 5):
            four_pair = True
            power_pairs = "4-pair (Alt A+B)"
        if (req_a + req_b) > 0:
            req_w = round((req_a + req_b) / 10.0, 1)
        if (alloc_a + alloc_b) > 0:
            alloc_w = round((alloc_a + alloc_b) / 10.0, 1)
        if 0 < pse_max_raw <= 1200:
            pse_max_w = round(pse_max_raw / 10.0, 1)

    eff_cls = bt_class if bt_class is not None else legacy_cls
    if eff_cls in (7, 8) or (alloc_w is not None and alloc_w > 60.0) or (pse_max_w is not None and pse_max_w > 60.0):
        standard = "802.3bt PoE++ (Type 4)"
        poe_type = "Type 4 (4-pair)"
        four_pair = True
    elif eff_cls in (5, 6) or (alloc_w is not None and alloc_w > 30.0) or (pse_max_w is not None and pse_max_w > 30.0):
        standard = "802.3bt PoE++ (Type 3)"
        poe_type = "Type 3 (4-pair)"
        four_pair = True
    elif four_pair:
        standard = "802.3bt PoE++ (Type 3)"
        poe_type = "Type 3 (4-pair)"
    elif is_type2 or eff_cls == 4 or (alloc_w is not None and alloc_w > 15.5):
        standard = "802.3at PoE+"
        poe_type = "Type 2 (2-pair)"
    elif supported or enabled:
        standard = "802.3af PoE"
        poe_type = "Type 1 (2-pair)"
    else:
        return None

    return {
        "supported": supported or enabled or bool(alloc_w),
        "enabled": enabled or bool(alloc_w),
        "standard": standard,
        "poe_type": poe_type,
        "power_class": power_class,
        "allocated_watts": alloc_w,
        "requested_watts": req_w,
        "pse_max_watts": pse_max_w,
        "four_pair": four_pair,
        "power_pairs": power_pairs,
        "source_protocol": "LLDP 802.3bt/at MDI TLV",
    }


def parse_dhcp_packet_summary(ipv4_payload: bytes, src_mac_str: str) -> Optional[Dict[str, Any]]:
    """Inspect a raw IPv4 payload for UDP 67/68 DHCP DISCOVER/OFFER/ACK telemetry."""
    if len(ipv4_payload) < 20 + 8 + 240:
        return None
    ihl = (ipv4_payload[0] & 0x0F) * 4
    if ihl < 20 or ipv4_payload[9] != 17 or len(ipv4_payload) < ihl + 8 + 240:
        return None
    sport, dport = struct.unpack("!HH", ipv4_payload[ihl : ihl + 4])
    if {sport, dport} != {67, 68}:
        return None

    bootp = ipv4_payload[ihl + 8 :]
    if len(bootp) < 240 or bootp[236:240] != _DHCP_MAGIC:
        return None

    op = bootp[0]
    xid = struct.unpack("!I", bootp[4:8])[0]
    yiaddr = socket.inet_ntoa(bootp[16:20])
    siaddr = socket.inet_ntoa(bootp[20:24])
    ip_src = socket.inet_ntoa(ipv4_payload[12:16])

    msg_type = 0
    server_id = ""
    router_ip = ""
    dns_ip = ""
    subnet_mask = ""
    lease_time_s: Optional[int] = None
    domain_name = ""
    ntp_server = ""
    tftp_server = ""
    boot_file = ""
    vendor_opt43 = ""
    wpad_url = ""

    idx = 240
    while idx < len(bootp):
        opt = bootp[idx]
        idx += 1
        if opt == 0:
            continue
        if opt == 255 or idx >= len(bootp):
            break
        olen = bootp[idx]
        idx += 1
        oval = bootp[idx : idx + olen]
        idx += olen

        if opt == 53 and len(oval) >= 1:
            msg_type = oval[0]
        elif opt == 54 and len(oval) >= 4:
            server_id = socket.inet_ntoa(oval[:4])
        elif opt == 1 and len(oval) >= 4:
            subnet_mask = socket.inet_ntoa(oval[:4])
        elif opt == 3 and len(oval) >= 4:
            router_ip = socket.inet_ntoa(oval[:4])
        elif opt == 6 and len(oval) >= 4:
            dns_ip = socket.inet_ntoa(oval[:4])
        elif opt == 15 and oval:
            domain_name = oval.decode("utf-8", errors="ignore").strip("\x00 ")
        elif opt == 42 and len(oval) >= 4:
            ntp_server = socket.inet_ntoa(oval[:4])
        elif opt == 43 and oval:
            printable = sum(1 for b in oval if 32 <= b <= 126)
            if printable / len(oval) >= 0.7:
                vendor_opt43 = oval.decode("ascii", errors="ignore").strip("\x00 ")
            else:
                vendor_opt43 = ":".join(f"{b:02X}" for b in oval[:16])
        elif opt == 51 and len(oval) >= 4:
            lease_time_s = struct.unpack("!I", oval[:4])[0]
        elif opt == 66 and oval:
            tftp_server = oval.decode("utf-8", errors="ignore").strip("\x00 ")
        elif opt == 67 and oval:
            boot_file = oval.decode("utf-8", errors="ignore").strip("\x00 ")
        elif opt == 150 and len(oval) >= 4:
            tftp_server = socket.inet_ntoa(oval[:4])
        elif opt == 252 and oval:
            wpad_url = oval.decode("utf-8", errors="ignore").strip("\x00 ")

    if op == 1 and msg_type not in (1, 3):
        return None
    if op == 2 and msg_type not in (2, 5):
        return None
    if msg_type not in (1, 2, 3, 5):
        return None

    srv_ip = server_id or (siaddr if siaddr != "0.0.0.0" else ip_src)
    return {
        "msg_type": msg_type,
        "xid": xid,
        "server_ip": srv_ip,
        "offered_ip": yiaddr if yiaddr != "0.0.0.0" else "—",
        "server_mac": src_mac_str,
        "router_ip": router_ip or "—",
        "dns_ip": dns_ip or "—",
        "subnet_mask": subnet_mask or "—",
        "lease_time_s": lease_time_s,
        "domain_name": domain_name or "—",
        "ntp_server": ntp_server or "—",
        "tftp_server": tftp_server or "—",
        "boot_file": boot_file or "—",
        "vendor_opt43": vendor_opt43 or "—",
        "wpad_url": wpad_url or "—",
    }
