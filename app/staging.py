"""Bench Staging / Pre-Deployment Kit: ephemeral wired DHCP (Opt 43/66/150) & device inventory."""

from __future__ import annotations

import contextlib
import csv
import io
import ipaddress
import os
import re
import socket
import sqlite3
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .audit import DEFAULT_DB_PATH, _csv_safe
from .models import BenchStagingState, StagedDevice, TesterSnapshot
from .net_config import validate_wired_iface
from .oui_db import lookup_mac_vendor

DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
_DEMO_STAGE_DEVICES = [
    ("02:AA:44:10:00:01", "Axis Comm.", "198.18.0.101", "axis-lobby-01", "AXIS Q3538-LVE", "IDF2-SW03:1/17", "802.3at PoE+ (18.2W)", [80, 443, 554]),
    ("02:AA:44:10:00:02", "Ubiquiti Inc.", "198.18.0.102", "u6-pro-fl2-a", "ubnt", "IDF2-SW03:1/17", "802.3at PoE+ (11.4W)", [22, 8080]),
    ("02:AA:44:10:00:03", "Yealink", "198.18.0.103", "sip-t54w-103", "yealink", "IDF2-SW03:1/17", "802.3af PoE (5.2W)", [80, 443, 5060]),
    ("02:AA:44:10:00:04", "Grandstream Networks", "198.18.0.104", "gds3710-door", "Grandstream", "IDF2-SW03:1/17", "802.3af PoE (7.8W)", [80, 443, 554, 5060]),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _encode_option43_bytes(val: str) -> bytes:
    """Encode Option 43 either as hex (e.g. '0104c0a8010a' or '01:04:...') or ASCII string."""
    raw = (val or "").strip()
    if not raw:
        return b""
    hex_clean = re.sub(r"[:\-\s]", "", raw)
    if re.fullmatch(r"[0-9A-Fa-f]{4,}", hex_clean) and len(hex_clean) % 2 == 0:
        return bytes.fromhex(hex_clean)
    return raw.encode("ascii", errors="ignore")[:240]


def parse_dhcp_request_meta(raw: bytes) -> Optional[dict]:
    """Parse an RFC 2131 DHCP DISCOVER/REQUEST packet into metadata."""
    if not raw or len(raw) < 244:
        return None
    if raw[0] != 1:  # BOOTREQUEST
        return None
    if raw[236:240] != DHCP_MAGIC_COOKIE:
        return None
    xid = raw[4:8]
    chaddr = raw[28:34]
    mac = ":".join(f"{b:02X}" for b in chaddr)

    msg_type = 0
    hostname = ""
    vendor_class = ""
    req_ip = ""
    idx = 240
    while idx < len(raw):
        opt = raw[idx]
        idx += 1
        if opt == 255:
            break
        if opt == 0:
            continue
        if idx >= len(raw):
            break
        ln = raw[idx]
        idx += 1
        if idx + ln > len(raw):
            break
        val = raw[idx : idx + ln]
        idx += ln
        if opt == 53 and ln == 1:
            msg_type = val[0]
        elif opt == 12:
            hostname = val.decode("utf-8", errors="ignore").strip()[:64]
        elif opt == 60:
            vendor_class = val.decode("utf-8", errors="ignore").strip()[:80]
        elif opt == 50 and ln == 4:
            req_ip = socket.inet_ntoa(val)
    return {
        "xid": xid,
        "client_mac": mac,
        "msg_type": msg_type,
        "hostname": hostname,
        "vendor_class": vendor_class,
        "requested_ip": req_ip,
    }


def build_dhcp_reply_packet(
    xid: bytes,
    client_mac: str,
    offered_ip: str,
    server_ip: str,
    subnet_mask: str = "255.255.255.0",
    msg_type: int = 2,  # 2=OFFER, 5=ACK
    option_43: str = "",
    option_66: str = "",
    option_150: str = "",
    boot_file: str = "",
) -> bytes:
    """Build an RFC 2131 DHCPOFFER/DHCPACK packet carrying staging Options 43/66/150."""
    mac_bytes = bytes.fromhex(client_mac.replace(":", "").replace("-", ""))
    pkt = bytearray(236)
    pkt[0] = 2  # BOOTREPLY
    pkt[1] = 1  # Ethernet
    pkt[2] = 6  # HW addr len
    pkt[4:8] = xid[:4].ljust(4, b"\x00")
    pkt[16:20] = socket.inet_aton(offered_ip)
    pkt[20:24] = socket.inet_aton(server_ip)
    pkt[28:34] = mac_bytes[:6]
    if boot_file:
        bf = boot_file.encode("ascii", errors="ignore")[:127]
        pkt[108 : 108 + len(bf)] = bf
    pkt.extend(DHCP_MAGIC_COOKIE)

    def _opt(code: int, payload: bytes) -> None:
        if payload:
            pkt.extend(bytes([code, len(payload)]) + payload)

    _opt(53, bytes([msg_type]))
    _opt(54, socket.inet_aton(server_ip))
    _opt(51, struct.pack("!I", 3600))
    _opt(1, socket.inet_aton(subnet_mask))
    _opt(3, socket.inet_aton(server_ip))
    if option_43:
        _opt(43, _encode_option43_bytes(option_43))
    if option_66:
        _opt(66, option_66.strip().encode("ascii", errors="ignore")[:120])
    if option_150:
        try:
            _opt(150, socket.inet_aton(option_150.strip()))
        except OSError:
            pass
    pkt.append(255)
    return bytes(pkt)


class _BenchDhcpServer:
    def __init__(self, on_lease: Callable[[dict], None]) -> None:
        self._on_lease = on_lease
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.running = False
        self._leases: Dict[str, str] = {}

    def start(
        self,
        iface: str,
        pool_start: str,
        pool_end: str,
        option_43: str,
        option_66: str,
        option_150: str,
        boot_file: str,
        demo_mode: bool,
    ) -> None:
        self.stop()
        if demo_mode or os.name == "nt":
            self.running = True
            return
        clean_if = validate_wired_iface(iface)
        start_ip = ipaddress.IPv4Address(pool_start)
        end_ip = ipaddress.IPv4Address(pool_end)
        if int(end_ip) < int(start_ip):
            raise ValueError("pool_end must be >= pool_start")
        server_ip = str(ipaddress.IPv4Address(int(start_ip) - (int(start_ip) % 256) + 1))
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if hasattr(socket, "SO_BINDTODEVICE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, clean_if.encode("ascii") + b"\x00")
        sock.settimeout(0.6)
        sock.bind(("0.0.0.0", 67))
        self._sock = sock
        self._stop.clear()
        self.running = True
        self._next_int = int(start_ip)
        self._end_int = int(end_ip)

        def _loop() -> None:
            while not self._stop.is_set() and self._sock:
                try:
                    data, _ = self._sock.recvfrom(1500)
                    meta = parse_dhcp_request_meta(data)
                    if not meta or meta["msg_type"] not in (1, 3):
                        continue
                    mac = meta["client_mac"]
                    if mac not in self._leases:
                        if self._next_int > self._end_int:
                            continue
                        self._leases[mac] = str(ipaddress.IPv4Address(self._next_int))
                        self._next_int += 1
                    ip_out = self._leases[mac]
                    reply_type = 2 if meta["msg_type"] == 1 else 5
                    pkt = build_dhcp_reply_packet(
                        meta["xid"], mac, ip_out, server_ip, "255.255.255.0", reply_type,
                        option_43, option_66, option_150, boot_file,
                    )
                    self._sock.sendto(pkt, ("255.255.255.255", 68))
                    meta["assigned_ip"] = ip_out
                    self._on_lease(meta)
                except socket.timeout:
                    continue
                except OSError:
                    break

        self._thread = threading.Thread(target=_loop, name="jacktrace-bench-dhcp", daemon=True)
        self._thread.start()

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


class BenchStagingManager:
    def __init__(
        self,
        db_path: Path = DEFAULT_DB_PATH,
        on_change: Optional[Callable[[], None]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self._on_change = on_change or (lambda: None)
        self._lock = threading.Lock()
        self._latest_lease: Optional[dict] = None
        self._demo_idx = 0
        self._dhcp = _BenchDhcpServer(on_lease=self._on_dhcp_lease)
        self._cfg = {
            "dhcp_iface": "",
            "pool_start": "198.18.0.100",
            "pool_end": "198.18.0.200",
            "option_43": "",
            "option_66": "",
            "option_150": "",
            "boot_file": "",
            "session_name": "Default Bench",
        }
        self._status = "Idle"
        self._error = ""
        self._init_db()

    def set_db_path(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS staging_devices (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_name TEXT NOT NULL,
                        staged_at TEXT NOT NULL,
                        mac TEXT NOT NULL,
                        vendor TEXT NOT NULL DEFAULT 'Unknown',
                        assigned_ip TEXT NOT NULL DEFAULT '—',
                        hostname TEXT NOT NULL DEFAULT '—',
                        vendor_class TEXT NOT NULL DEFAULT '',
                        lldp_info TEXT NOT NULL DEFAULT '—',
                        poe_summary TEXT NOT NULL DEFAULT '—',
                        open_ports_csv TEXT NOT NULL DEFAULT '',
                        asset_tag TEXT NOT NULL DEFAULT '',
                        notes TEXT NOT NULL DEFAULT '',
                        printed INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )

    def _on_dhcp_lease(self, meta: dict) -> None:
        self._latest_lease = meta
        self._status = f"Leased {meta.get('assigned_ip', '—')} to {meta.get('client_mac', '—')}"
        self._on_change()

    def toggle_dhcp(
        self,
        enable: bool,
        iface: str,
        demo_mode: bool,
        pool_start: str = "198.18.0.100",
        pool_end: str = "198.18.0.200",
        option_43: str = "",
        option_66: str = "",
        option_150: str = "",
        boot_file: str = "",
        session_name: str = "Default Bench",
    ) -> BenchStagingState:
        self._error = ""
        if not enable:
            self._dhcp.stop()
            self._status = "Idle"
            self._on_change()
            return self.snapshot()

        if not demo_mode:
            validate_wired_iface(iface)
        ipaddress.IPv4Address(pool_start.strip())
        ipaddress.IPv4Address(pool_end.strip())
        self._cfg = {
            "dhcp_iface": iface,
            "pool_start": pool_start.strip(),
            "pool_end": pool_end.strip(),
            "option_43": option_43.strip()[:240],
            "option_66": option_66.strip()[:120],
            "option_150": option_150.strip()[:64],
            "boot_file": boot_file.strip()[:120],
            "session_name": (session_name.strip() or "Default Bench")[:64],
        }
        try:
            self._dhcp.start(
                iface=iface,
                pool_start=self._cfg["pool_start"],
                pool_end=self._cfg["pool_end"],
                option_43=self._cfg["option_43"],
                option_66=self._cfg["option_66"],
                option_150=self._cfg["option_150"],
                boot_file=self._cfg["boot_file"],
                demo_mode=demo_mode,
            )
            self._status = (
                f"Bench DHCP active on {iface} (Demo)"
                if demo_mode
                else f"Bench DHCP active on {iface} ({self._cfg['pool_start']}–{self._cfg['pool_end']})"
            )
        except Exception as exc:
            self._error = str(exc)[:140]
            self._status = "Start failed"
        self._on_change()
        return self.snapshot()

    def capture_device(
        self,
        snap: TesterSnapshot,
        asset_tag: str = "",
        notes: str = "",
        demo_mode: bool = False,
    ) -> StagedDevice:
        sess = self._cfg["session_name"]
        ts = _now_iso()
        if demo_mode:
            mac, vendor, ip, hname, vcls, lldp, poe, ports = _DEMO_STAGE_DEVICES[self._demo_idx % len(_DEMO_STAGE_DEVICES)]
            self._demo_idx += 1
            tag = (asset_tag or f"AST-{self._demo_idx:03d}").strip()[:48]
        else:
            lease = self._latest_lease or {}
            mac = lease.get("client_mac") or snap.switch.chassis_mac or snap.link.mac_address
            vendor = lookup_mac_vendor(mac)
            ip = lease.get("assigned_ip") or snap.l3.ipv4_address
            hname = lease.get("hostname") or "—"
            vcls = lease.get("vendor_class") or ""
            lldp = f"{snap.switch.switch_name}:{snap.switch.port_id}" if snap.switch.detected else "—"
            poe = f"{snap.poe.standard} ({snap.poe.allocated_watts or 0}W)" if snap.poe.enabled else "No PoE"
            ports = []
            tag = (asset_tag or "").strip()[:48]

        with self._lock:
            with contextlib.closing(self._connect()) as conn, conn:
                cur = conn.execute(
                    """
                    INSERT INTO staging_devices (
                        session_name, staged_at, mac, vendor, assigned_ip, hostname,
                        vendor_class, lldp_info, poe_summary, open_ports_csv, asset_tag, notes, printed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (sess, ts, mac, vendor, ip, hname, vcls, lldp, poe, ",".join(str(p) for p in ports), tag, (notes or "").strip()[:160]),
                )
                rid = int(cur.lastrowid)
        self._status = f"Staged {tag or mac}"
        self._on_change()
        return self.get_device(rid)

    def get_device(self, device_id: int) -> StagedDevice:
        with self._lock:
            with contextlib.closing(self._connect()) as conn:
                r = conn.execute("SELECT * FROM staging_devices WHERE id=?", (int(device_id),)).fetchone()
        if r is None:
            raise KeyError(f"Staged device {device_id} not found")
        return self._row_to_model(r)

    @staticmethod
    def _row_to_model(r: sqlite3.Row) -> StagedDevice:
        ports = [int(x) for x in str(r["open_ports_csv"] or "").split(",") if x.strip().isdigit()]
        return StagedDevice(
            id=int(r["id"]),
            session_name=r["session_name"],
            staged_at=r["staged_at"],
            mac=r["mac"],
            vendor=r["vendor"],
            assigned_ip=r["assigned_ip"],
            hostname=r["hostname"],
            vendor_class=r["vendor_class"],
            lldp_info=r["lldp_info"],
            poe_summary=r["poe_summary"],
            open_ports=ports,
            asset_tag=r["asset_tag"],
            notes=r["notes"],
            printed=bool(r["printed"]),
        )

    def update_device(self, device_id: int, asset_tag: str, notes: str) -> None:
        with self._lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute(
                    "UPDATE staging_devices SET asset_tag=?, notes=? WHERE id=?",
                    ((asset_tag or "").strip()[:48], (notes or "").strip()[:160], int(device_id)),
                )
        self._on_change()

    def mark_printed(self, device_id: int) -> None:
        with self._lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute("UPDATE staging_devices SET printed=1 WHERE id=?", (int(device_id),))
        self._on_change()

    def delete_device(self, device_id: int) -> None:
        with self._lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute("DELETE FROM staging_devices WHERE id=?", (int(device_id),))
        self._on_change()

    def clear_session(self) -> None:
        with self._lock:
            with contextlib.closing(self._connect()) as conn, conn:
                conn.execute("DELETE FROM staging_devices")
        self._status = "Cleared staged inventory"
        self._on_change()

    def generate_csv_text(self) -> str:
        st = self.snapshot()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Asset Tag", "MAC", "Vendor", "IP", "Hostname", "Option 60 Class", "LLDP", "PoE", "Ports", "Notes", "Printed", "Staged At"])
        for d in reversed(st.devices):
            w.writerow([
                _csv_safe(d.asset_tag),
                _csv_safe(d.mac),
                _csv_safe(d.vendor),
                _csv_safe(d.assigned_ip),
                _csv_safe(d.hostname),
                _csv_safe(d.vendor_class),
                _csv_safe(d.lldp_info),
                _csv_safe(d.poe_summary),
                ",".join(str(p) for p in d.open_ports),
                _csv_safe(d.notes),
                "YES" if d.printed else "NO",
                _csv_safe(d.staged_at),
            ])
        return buf.getvalue()

    def snapshot(self) -> BenchStagingState:
        with self._lock:
            with contextlib.closing(self._connect()) as conn:
                cnt = int(conn.execute("SELECT COUNT(*) FROM staging_devices").fetchone()[0])
                rows = conn.execute("SELECT * FROM staging_devices ORDER BY id DESC LIMIT 100").fetchall()
        return BenchStagingState(
            dhcp_running=self._dhcp.running,
            dhcp_iface=self._cfg["dhcp_iface"],
            pool_start=self._cfg["pool_start"],
            pool_end=self._cfg["pool_end"],
            option_43=self._cfg["option_43"],
            option_66=self._cfg["option_66"],
            option_150=self._cfg["option_150"],
            boot_file=self._cfg["boot_file"],
            session_name=self._cfg["session_name"],
            total_staged=cnt,
            status=self._status,
            error=self._error,
            devices=[self._row_to_model(r) for r in rows],
        )

    def shutdown(self) -> None:
        self._dhcp.stop()
