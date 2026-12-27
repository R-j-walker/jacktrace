"""Pure-Python mDNS / Bonjour & SSDP Service Browser + iPerf3 Auto-Discovery.

Zero external pip dependencies:
- Encodes/decodes RFC 6762 mDNS (UDP 224.0.0.251:5353) PTR, SRV, TXT, and A records
  with pointer-compression loop protection.
- Sends SSDP M-SEARCH probes (UDP 239.255.255.250:1900) to discover NAS boxes,
  IP cameras, UPnP gateways, and media/Cast endpoints.
- Advertises local JackTrace iPerf3 servers over `_iperf3._tcp.local` via both a
  lightweight built-in UDP multicast responder and `avahi-publish-service` when
  available on Linux.
"""

from __future__ import annotations

import asyncio
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

from .models import DiscoveredService, ServiceBrowserState

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353
SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900

TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_SRV = 33
CLASS_IN = 1
CLASS_IN_FLUSH = 0x8001

IPERF_MDNS_TYPE = "_iperf3._tcp.local"

DEFAULT_MDNS_SERVICES = (
    "_iperf3._tcp.local",
    "_jacktrace._tcp.local",
    "_ipp._tcp.local",
    "_ipps._tcp.local",
    "_printer._tcp.local",
    "_pdl-datastream._tcp.local",
    "_rtsp._tcp.local",
    "_onvif._tcp.local",
    "_axis-video._tcp.local",
    "_smb._tcp.local",
    "_afpovertcp._tcp.local",
    "_nfs._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_http._tcp.local",
    "_https._tcp.local",
    "_ssh._tcp.local",
    "_services._dns-sd._udp.local",
)


def classify_service_category(service_type: str, name: str = "", txt: Optional[List[str]] = None) -> str:
    st = (service_type or "").lower()
    nm = (name or "").lower()
    joined = f"{st} {nm} {' '.join(txt or [])}".lower()

    if "_iperf3." in st or "iperf" in nm:
        return "iperf3"
    if any(k in st for k in ("_ipp.", "_ipps.", "_printer.", "_pdl-datastream.")) or any(
        k in joined for k in ("printer", "laserjet", "brother", "epson", "canon", "cups", "mfp")
    ):
        return "printer"
    if any(k in st for k in ("_rtsp.", "_onvif.", "_axis-video.")) or any(
        k in joined for k in ("camera", "onvif", "axis", "hikvision", "dahua", "reolink", "unifi protect", "nvr")
    ):
        return "camera"
    if any(k in st for k in ("_smb.", "_afpovertcp.", "_nfs.")) or any(
        k in joined for k in ("synology", "qnap", "truenas", "freenas", "nas", "diskstation")
    ):
        return "nas"
    if any(k in st for k in ("_airplay.", "_raop.", "_googlecast.", "_spotify-connect.")) or any(
        k in joined for k in ("airplay", "chromecast", "googlecast", "apple tv", "sonos", "mediarenderer", "dlna")
    ):
        return "cast"
    if any(k in st for k in ("_ssh.", "_jacktrace.")) or any(
        k in joined for k in ("internetgatewaydevice", "wanipconnection", "router", "switch", "ubiquiti", "aruba", "mikrotik")
    ):
        return "network"
    return "other"


def encode_dns_name(name: str) -> bytes:
    clean = (name or "").strip().rstrip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for part in clean.split("."):
        raw = part.encode("utf-8")[:63]
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Decode a DNS wire-format domain name with compression pointer loop protection."""
    labels: List[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    seen_offsets = set()
    pkt_len = len(packet)

    while pos < pkt_len:
        if pos in seen_offsets:
            break
        seen_offsets.add(pos)
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= pkt_len:
                break
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            if ptr >= pkt_len:
                break
            pos = ptr
            continue
        pos += 1
        if pos + length > pkt_len:
            break
        labels.append(packet[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
        if not jumped:
            end_pos = pos

    return ".".join(labels), max(end_pos, offset + 1 if offset < pkt_len else offset)


def _is_valid_lan_ipv4(ip: str) -> bool:
    s = (ip or "").strip()
    if not s or s == "—":
        return False
    try:
        packed = socket.inet_aton(s)
    except OSError:
        return False
    return packed[0] not in (0, 127)


def _extract_txt_lan_ip(txt: List[str]) -> Optional[str]:
    """Return a valid LAN IPv4 explicitly advertised in TXT (`ip=x.x.x.x`), if present."""
    for item in txt or []:
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        if k.strip().lower() == "ip":
            cand = v.strip()
            if _is_valid_lan_ipv4(cand):
                return cand
    return None


def build_mdns_query(service_types: List[str], unicast_response: bool = True) -> bytes:
    """Build an RFC 6762 mDNS PTR query packet for one or more service types."""
    valid = [s.strip().rstrip(".") for s in service_types if (s or "").strip()]
    header = struct.pack("!HHHHHH", 0, 0x0000, len(valid), 0, 0, 0)
    body = bytearray()
    qclass = (CLASS_IN | 0x8000) if unicast_response else CLASS_IN
    for st in valid:
        body.extend(encode_dns_name(st))
        # QTYPE=PTR (12); QU bit (0x8000) requests unicast reply to ephemeral querier port
        body.extend(struct.pack("!HH", TYPE_PTR, qclass))
    return header + bytes(body)


def _encode_txt_rdata(txt_items: List[str]) -> bytes:
    out = bytearray()
    for item in txt_items:
        raw = str(item).encode("utf-8")[:255]
        out.append(len(raw))
        out.extend(raw)
    if not out:
        out.append(0)
    return bytes(out)


def _decode_txt_rdata(rdata: bytes) -> List[str]:
    items: List[str] = []
    pos = 0
    n = len(rdata)
    while pos < n:
        ln = rdata[pos]
        pos += 1
        if ln == 0:
            continue
        if pos + ln > n:
            break
        val = rdata[pos : pos + ln].decode("utf-8", errors="replace").strip()
        if val:
            items.append(val)
        pos += ln
    return items


def build_mdns_service_announcement(
    instance_name: str,
    service_type: str,
    host_fqdn: str,
    ipv4: str,
    port: int,
    txt_items: Optional[List[str]] = None,
    ttl: int = 120,
    include_meta_ptr: bool = True,
) -> bytes:
    """Build an unsolicited mDNS response packet advertising PTR + SRV + TXT + A."""
    svc = service_type.strip().rstrip(".")
    inst_fqdn = f"{instance_name.strip().rstrip('.')}.{svc}"
    target_host = host_fqdn.strip().rstrip(".")
    if not target_host.endswith(".local"):
        target_host = f"{target_host}.local"

    records: List[bytes] = []

    def _add_rr(name: str, rtype: int, rclass: int, rr_ttl: int, rdata: bytes) -> None:
        records.append(encode_dns_name(name) + struct.pack("!HHIH", rtype, rclass, rr_ttl, len(rdata)) + rdata)

    # 0. DNS-SD meta-query PTR: _services._dns-sd._udp.local -> _iperf3._tcp.local
    if include_meta_ptr and ttl > 0:
        _add_rr("_services._dns-sd._udp.local", TYPE_PTR, CLASS_IN, ttl, encode_dns_name(svc))
    # 1. PTR: _iperf3._tcp.local -> JackTrace-host._iperf3._tcp.local
    _add_rr(svc, TYPE_PTR, CLASS_IN, ttl, encode_dns_name(inst_fqdn))
    # 2. SRV: instance -> priority 0, weight 0, port, target host
    srv_rdata = struct.pack("!HHH", 0, 0, int(port)) + encode_dns_name(target_host)
    _add_rr(inst_fqdn, TYPE_SRV, CLASS_IN_FLUSH, ttl, srv_rdata)
    # 3. TXT: instance -> key=value metadata
    _add_rr(inst_fqdn, TYPE_TXT, CLASS_IN_FLUSH, ttl, _encode_txt_rdata(txt_items or []))
    # 4. A: host.local -> ipv4 (never advertise loopback 127.x onto the LAN)
    if _is_valid_lan_ipv4(ipv4):
        try:
            ip_bytes = socket.inet_aton(ipv4.strip())
            _add_rr(target_host, TYPE_A, CLASS_IN_FLUSH, ttl, ip_bytes)
        except OSError:
            pass

    header = struct.pack("!HHHHHH", 0, 0x8400, 0, len(records), 0, 0)
    return header + b"".join(records)


def parse_mdns_packet(packet: bytes) -> dict:
    """Parse an mDNS packet into questions and PTR/SRV/TXT/A resource records."""
    res = {"is_response": False, "questions": [], "question_qu": [], "ptrs": [], "srvs": {}, "txts": {}, "addrs": {}}
    if not packet or len(packet) < 12:
        return res

    _txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    res["is_response"] = bool(flags & 0x8000)
    pos = 12
    pkt_len = len(packet)

    for _ in range(min(qdcount, 64)):
        if pos >= pkt_len:
            break
        qname, pos = decode_dns_name(packet, pos)
        if pos + 4 > pkt_len:
            break
        qtype, qclass = struct.unpack("!HH", packet[pos : pos + 4])
        pos += 4
        res["questions"].append((qname.lower(), qtype, qclass & 0x7FFF))
        res["question_qu"].append(bool(qclass & 0x8000))

    total_rrs = min(ancount + nscount + arcount, 256)
    for _ in range(total_rrs):
        if pos >= pkt_len:
            break
        rname, pos = decode_dns_name(packet, pos)
        if pos + 10 > pkt_len:
            break
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", packet[pos : pos + 10])
        pos += 10
        if pos + rdlen > pkt_len:
            break
        rdata_start = pos
        rdata = packet[pos : pos + rdlen]
        pos += rdlen

        if ttl == 0:
            continue

        rname_l = rname.rstrip(".")
        if rtype == TYPE_PTR:
            target, _ = decode_dns_name(packet, rdata_start)
            if target:
                res["ptrs"].append((rname_l, target.rstrip(".")))
        elif rtype == TYPE_SRV and rdlen >= 6:
            _prio, _weight, port = struct.unpack("!HHH", rdata[:6])
            target, _ = decode_dns_name(packet, rdata_start + 6)
            res["srvs"][rname_l.lower()] = (target.rstrip("."), int(port), rname_l)
        elif rtype == TYPE_TXT:
            res["txts"][rname_l.lower()] = _decode_txt_rdata(rdata)
        elif rtype == TYPE_A and rdlen == 4:
            res["addrs"][rname_l.lower()] = socket.inet_ntoa(rdata)

    return res


def parse_ssdp_response(raw_text: str, sender_ip: str = "") -> Optional[DiscoveredService]:
    """Parse an SSDP HTTP/1.1 M-SEARCH response into a DiscoveredService."""
    if not raw_text:
        return None
    headers: Dict[str, str] = {}
    lines = raw_text.replace("\r\n", "\n").split("\n")
    if not lines or ("200" not in lines[0] and "NOTIFY" not in lines[0].upper()):
        return None
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()

    st = headers.get("st") or headers.get("nt") or "ssdp:device"
    server = headers.get("server") or ""
    loc = headers.get("location") or ""
    usn = headers.get("usn") or ""

    ip = sender_ip or "—"
    port = 0
    host = ip
    if loc:
        try:
            parsed = urllib.parse.urlparse(loc)
            # Only adopt hostname from LOCATION when sender_ip is absent; otherwise keep sender_ip authoritative
            if not sender_ip and parsed.hostname:
                ip = parsed.hostname
                host = parsed.hostname
            if parsed.port:
                port = int(parsed.port)
            elif parsed.scheme == "https":
                port = 443
            elif parsed.scheme == "http":
                port = 80
        except ValueError:
            pass

    # Derive a friendly display name from SERVER / ST
    short_st = st.split(":")[-2] if ":" in st and len(st.split(":")) >= 3 else st
    if server:
        clean_srv = re.sub(r"\s+UPnP/\S+", "", server, flags=re.IGNORECASE).strip()
        name = clean_srv[:44] or short_st[:44]
    else:
        name = short_st[:44] or f"UPnP Device ({ip})"

    txt = [x for x in (f"ST={st}", f"LOC={loc}" if loc else "", f"USN={usn[:48]}" if usn else "") if x]
    cat = classify_service_category(st, f"{name} {server}", txt)
    now_str = datetime.now(timezone.utc).strftime("%H:%M:%S")
    return DiscoveredService(
        name=name,
        service_type=short_st[:36] or "SSDP",
        protocol="SSDP",
        category=cat,
        host=host,
        ip=ip,
        port=port,
        txt=txt[:4],
        is_jacktrace=False,
        last_seen=now_str,
    )


def _build_services_from_mdns_cache(
    ptrs: List[Tuple[str, str]],
    srvs: Dict[str, Tuple[str, int, str]],
    txts: Dict[str, List[str]],
    addrs: Dict[str, str],
) -> List[DiscoveredService]:
    services: Dict[Tuple[str, str, int], DiscoveredService] = {}
    now_str = datetime.now(timezone.utc).strftime("%H:%M:%S")

    # Map instance -> service_type from PTR records
    inst_to_type: Dict[str, Tuple[str, str]] = {}
    for svc_type, inst in ptrs:
        if svc_type.lower() == "_services._dns-sd._udp.local":
            continue
        inst_to_type[inst.lower()] = (inst, svc_type)

    # Also include any SRV records directly observed even if PTR wasn't captured
    for inst_low, (_host, _port, orig_inst) in srvs.items():
        if inst_low not in inst_to_type:
            parts = orig_inst.split(".", 1)
            svc_t = parts[1] if len(parts) > 1 else "_service._tcp.local"
            inst_to_type[inst_low] = (orig_inst, svc_t)

    for inst_low, (orig_inst, svc_type) in inst_to_type.items():
        srv = srvs.get(inst_low)
        host = srv[0] if srv else "—"
        port = srv[1] if srv else 0
        txt = txts.get(inst_low, [])
        ip = addrs.get(host.lower(), "—") if host and host != "—" else "—"

        # Strip service_type suffix from instance name for cleaner display
        disp_name = orig_inst
        suffix = f".{svc_type}"
        if disp_name.lower().endswith(suffix.lower()):
            disp_name = disp_name[: -len(suffix)]
        disp_name = disp_name.strip(".") or orig_inst

        is_jt = any("app=jacktrace" in t.lower() for t in txt) or "jacktrace" in disp_name.lower() or "_jacktrace." in svc_type.lower()
        # Prefer explicit wired bind IP from JackTrace TXT over whichever dual-homed A record arrived last
        if is_jt:
            txt_ip = _extract_txt_lan_ip(txt)
            if txt_ip:
                ip = txt_ip
        cat = classify_service_category(svc_type, disp_name, txt)

        key = (svc_type.lower(), ip if ip != "—" else disp_name.lower(), port)
        services[key] = DiscoveredService(
            name=disp_name[:48],
            service_type=svc_type[:40],
            protocol="mDNS",
            category=cat,
            host=host,
            ip=ip,
            port=port,
            txt=txt[:6],
            is_jacktrace=is_jt,
            last_seen=now_str,
        )

    return list(services.values())


def _open_mdns_multicast_listener(bind_ip: str = "") -> Optional[socket.socket]:
    """Open an optional UDP 5353 multicast listener for strict multicast-only mDNS replies."""
    msock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        msock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                msock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        msock.bind(("", MDNS_PORT))
        joined = False
        for iface_ip in ([bind_ip.strip(), "0.0.0.0"] if _is_valid_lan_ipv4(bind_ip) else ["0.0.0.0"]):
            try:
                mreq = struct.pack("4s4s", socket.inet_aton(MDNS_ADDR), socket.inet_aton(iface_ip))
                msock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                joined = True
            except OSError:
                pass
        if not joined:
            msock.close()
            return None
        msock.setblocking(False)
        return msock
    except OSError:
        try:
            msock.close()
        except OSError:
            pass
        return None


def browse_mdns_sync(
    service_types: Optional[List[str]] = None,
    timeout_sec: float = 1.8,
    bind_ip: str = "",
) -> List[DiscoveredService]:
    """Send mDNS PTR queries over UDP 224.0.0.251:5353 and collect unicast + multicast replies."""
    q_types = list(service_types or DEFAULT_MDNS_SERVICES)
    ptrs: List[Tuple[str, str]] = []
    srvs: Dict[str, Tuple[str, int, str]] = {}
    txts: Dict[str, List[str]] = {}
    addrs: Dict[str, str] = {}

    query_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    mcast_sock: Optional[socket.socket] = None
    try:
        query_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        query_sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        try:
            query_sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        except OSError:
            pass
        # Bind ephemeral port explicitly so select() is valid on all OSes (incl. Windows)
        query_sock.bind(("", 0))
        query_sock.setblocking(False)

        mcast_sock = _open_mdns_multicast_listener(bind_ip=bind_ip)

        # Send QU=1 queries in small chunks on both wired bind_ip (if dual-homed) and default route
        iface_targets = ["0.0.0.0"]
        if _is_valid_lan_ipv4(bind_ip):
            iface_targets.insert(0, bind_ip.strip())

        chunk_size = 6
        for out_ip in iface_targets:
            try:
                query_sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(out_ip))
            except OSError:
                pass
            for i in range(0, len(q_types), chunk_size):
                pkt = build_mdns_query(q_types[i : i + chunk_size], unicast_response=True)
                try:
                    query_sock.sendto(pkt, (MDNS_ADDR, MDNS_PORT))
                except OSError:
                    pass

        read_socks = [query_sock] + ([mcast_sock] if mcast_sock is not None else [])
        deadline = time.monotonic() + max(0.4, float(timeout_sec))
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                rlist, _, _ = select.select(read_socks, [], [], min(0.25, rem))
            except OSError:
                break
            for rs in rlist:
                try:
                    data, (sender_ip, _sport) = rs.recvfrom(8192)
                except OSError:
                    continue
                parsed = parse_mdns_packet(data)
                if not parsed["is_response"]:
                    continue
                if len(srvs) < 256:
                    ptrs.extend(parsed["ptrs"][: max(0, 256 - len(ptrs))])
                    for sk, sv in parsed["srvs"].items():
                        if len(srvs) >= 256:
                            break
                        srvs[sk] = sv
                    for tk, tv in parsed["txts"].items():
                        if len(txts) >= 256:
                            break
                        txts[tk] = tv
                for h_low, a_ip in parsed["addrs"].items():
                    if len(addrs) >= 512 and h_low not in addrs:
                        break
                    # Never let a remote responder overwrite with loopback 127.x
                    if _is_valid_lan_ipv4(a_ip) or not _is_valid_lan_ipv4(sender_ip):
                        addrs[h_low] = a_ip
                # Fallback IP from packet source if A record omitted or invalid
                for _k, (h, _p, _orig) in parsed["srvs"].items():
                    if h and h.lower() not in addrs and sender_ip:
                        addrs[h.lower()] = sender_ip
    finally:
        for s in (query_sock, mcast_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    results = _build_services_from_mdns_cache(ptrs, srvs, txts, addrs)

    # Bonus: merge avahi-browse output on Linux if avahi-daemon is running
    if os.name != "nt" and shutil.which("avahi-browse"):
        avahi_cmds: List[List[str]] = []
        if service_types and len(service_types) <= 3:
            for st in service_types:
                st_clean = (st or "").strip().rstrip(".").removesuffix(".local")
                if st_clean and not st_clean.startswith(("_services.", "-")):
                    avahi_cmds.append(["avahi-browse", "-r", "-p", "-t", "--", st_clean])
        if not avahi_cmds:
            avahi_cmds.append(["avahi-browse", "-a", "-r", "-p", "-t"])
        for cmd in avahi_cmds:
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout:
                    results = _merge_services(results, parse_avahi_browse_output(proc.stdout, service_types))
            except (subprocess.TimeoutExpired, OSError):
                pass

    return results[:256]


def _unescape_avahi_field(text: str) -> str:
    return re.sub(r"\\(\d{3})", lambda m: chr(int(m.group(1))), text or "").strip()


def parse_avahi_browse_output(stdout: str, filter_types: Optional[List[str]] = None) -> List[DiscoveredService]:
    """Parse `avahi-browse -a -r -p -t` semicolon-delimited resolved lines."""
    out: List[DiscoveredService] = []
    now_str = datetime.now(timezone.utc).strftime("%H:%M:%S")
    allowed = {t.lower().removesuffix(".local") for t in filter_types} if filter_types else None
    for line in (stdout or "").splitlines():
        if not line.startswith("=;"):
            continue
        parts = line.split(";")
        if len(parts) < 9:
            continue
        proto = parts[2]
        if proto != "IPv4":
            continue
        name = _unescape_avahi_field(parts[3])
        stype = parts[4].strip()
        if allowed is not None and stype.lower() not in allowed:
            continue
        host = parts[6].strip()
        ip = parts[7].strip()
        try:
            port = int(parts[8])
        except ValueError:
            port = 0
        raw_txt = parts[9].strip() if len(parts) > 9 else ""
        txt = [m.strip('"') for m in re.findall(r'"([^"]*)"', raw_txt) if m.strip()]
        full_st = f"{stype}.local" if not stype.endswith(".local") else stype
        is_jt = any("app=jacktrace" in t.lower() for t in txt) or "jacktrace" in name.lower()
        if is_jt:
            txt_ip = _extract_txt_lan_ip(txt)
            if txt_ip:
                ip = txt_ip
        cat = classify_service_category(full_st, name, txt)
        out.append(
            DiscoveredService(
                name=name[:48],
                service_type=full_st[:40],
                protocol="mDNS",
                category=cat,
                host=host,
                ip=ip,
                port=port,
                txt=txt[:6],
                is_jacktrace=is_jt,
                last_seen=now_str,
            )
        )
    return out


def browse_ssdp_sync(timeout_sec: float = 1.8, bind_ip: str = "") -> List[DiscoveredService]:
    """Send SSDP M-SEARCH multicast discovery on 239.255.255.250:1900."""
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")

    seen: Dict[Tuple[str, str], DiscoveredService] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.25)

        iface_targets = ["0.0.0.0"]
        if _is_valid_lan_ipv4(bind_ip):
            iface_targets.insert(0, bind_ip.strip())

        sent_any = False
        for out_ip in iface_targets:
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(out_ip))
            except OSError:
                pass
            try:
                sock.sendto(msg, (SSDP_ADDR, SSDP_PORT))
                sent_any = True
            except OSError:
                pass
        if not sent_any:
            return []

        deadline = time.monotonic() + max(0.4, float(timeout_sec))
        while time.monotonic() < deadline:
            try:
                data, (sender_ip, _port) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            svc = parse_ssdp_response(data.decode("utf-8", errors="replace"), sender_ip=sender_ip)
            if svc is not None:
                key = (svc.ip, svc.name.lower())
                if key in seen:
                    if svc.category != "other":
                        seen[key] = svc
                elif len(seen) < 256:
                    seen[key] = svc
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return list(seen.values())


def _merge_services(a: List[DiscoveredService], b: List[DiscoveredService]) -> List[DiscoveredService]:
    merged: Dict[Tuple[str, str, int, str], DiscoveredService] = {}
    for svc in (*a, *b):
        key = (svc.protocol, svc.ip, svc.port, svc.name.lower())
        existing = merged.get(key)
        if existing is None or (len(svc.txt) > len(existing.txt)):
            merged[key] = svc
    cat_order = {"iperf3": 0, "printer": 1, "camera": 2, "nas": 3, "cast": 4, "network": 5, "other": 6}
    return sorted(
        merged.values(),
        key=lambda s: (cat_order.get(s.category, 9), 0 if s.is_jacktrace else 1, s.name.lower(), s.ip),
    )


class IperfMdnsAdvertiser:
    """Advertises a local JackTrace iPerf3 server over mDNS (`_iperf3._tcp.local`)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._avahi_lock = threading.Lock()
        self._stop_ev = threading.Event()
        self._dirty_ev = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._avahi_proc: Optional[subprocess.Popen] = None
        self.active: bool = False
        self.service_name: str = ""
        self._bind_ip: str = ""
        self._iface: str = "eth0"
        self._speed_mbps: Optional[int] = None
        self._demo_mode: bool = False
        self._port: int = 5201
        self._host_fqdn: str = "jacktrace.local"
        self._txt: List[str] = []

    @staticmethod
    def _build_txt(iface: str, speed_mbps: Optional[int], bind_ip: str) -> List[str]:
        txt = [
            "app=jacktrace",
            f"iface={iface or 'eth0'}",
            f"speed={speed_mbps or 1000}M",
        ]
        if _is_valid_lan_ipv4(bind_ip):
            txt.append(f"ip={bind_ip.strip()}")
        return txt

    def _stop_avahi_locked(self) -> None:
        if self._avahi_proc is not None:
            try:
                self._avahi_proc.terminate()
                self._avahi_proc.wait(timeout=1.5)
            except Exception:
                try:
                    self._avahi_proc.kill()
                except Exception:
                    pass
            self._avahi_proc = None

    def _spawn_avahi_publish(self, svc_name: str, port: int, txt: List[str]) -> None:
        with self._avahi_lock:
            self._stop_avahi_locked()
            if self._stop_ev.is_set():
                return
            if os.name != "nt" and shutil.which("avahi-publish-service"):
                try:
                    self._avahi_proc = subprocess.Popen(
                        ["avahi-publish-service", "--", svc_name, "_iperf3._tcp", str(port), *txt],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                except OSError:
                    self._avahi_proc = None

    def start(
        self,
        hostname: str,
        bind_ip: str,
        port: int = 5201,
        iface: str = "eth0",
        speed_mbps: Optional[int] = None,
        demo_mode: bool = False,
    ) -> Tuple[bool, str]:
        self.stop()
        clean_host = re.sub(r"[^A-Za-z0-9\-]", "", hostname or "jacktrace")[:32] or "jacktrace"
        svc_name = f"JackTrace-{clean_host}"
        clean_bind = bind_ip.strip() if _is_valid_lan_ipv4(bind_ip) else ""
        txt = self._build_txt(iface, speed_mbps, clean_bind)

        with self._lock:
            self.service_name = svc_name
            self._bind_ip = clean_bind
            self._iface = iface or "eth0"
            self._speed_mbps = speed_mbps
            self._port = int(port)
            self._host_fqdn = f"{clean_host}.local"
            self._txt = txt
            self.active = True
            self._demo_mode = bool(demo_mode)
            self._stop_ev.clear()
            self._dirty_ev.clear()

        if demo_mode:
            return True, svc_name

        # Optional Linux Avahi publish subprocess (works alongside avahi-daemon)
        self._spawn_avahi_publish(svc_name, int(port), txt)

        # Pure-Python UDP 5353 multicast responder thread
        t = threading.Thread(target=self._responder_loop, name="jt-mdns-iperf", daemon=True)
        self._thread = t
        t.start()
        return True, svc_name

    def update_metadata(
        self,
        bind_ip: str = "",
        iface: str = "",
        speed_mbps: Optional[int] = None,
    ) -> None:
        """Non-blocking update of advertised IPv4 / iface / speed metadata."""
        clean_ip = bind_ip.strip() if _is_valid_lan_ipv4(bind_ip) else ""
        clean_if = (iface or "").strip()
        with self._lock:
            if not self.active:
                return
            changed = False
            if clean_ip and clean_ip != self._bind_ip:
                self._bind_ip = clean_ip
                changed = True
            if clean_if and clean_if != self._iface:
                self._iface = clean_if
                changed = True
            if speed_mbps is not None and speed_mbps != self._speed_mbps:
                self._speed_mbps = speed_mbps
                changed = True
            if not changed:
                return
            self._txt = self._build_txt(self._iface, self._speed_mbps, self._bind_ip)
            self._dirty_ev.set()

    def update_bind_ip(self, bind_ip: str) -> None:
        """Update advertised IPv4 dynamically when a DHCP lease arrives after server start."""
        if not _is_valid_lan_ipv4(bind_ip):
            return
        self.update_metadata(bind_ip=bind_ip)

    def _build_current_packet(self, ttl: int = 120) -> Tuple[bytes, str, str, str]:
        with self._lock:
            svc_name = self.service_name
            host_fqdn = self._host_fqdn
            bind_ip = self._bind_ip
            port = self._port
            txt = list(self._txt)
        pkt = build_mdns_service_announcement(
            svc_name,
            IPERF_MDNS_TYPE,
            host_fqdn,
            bind_ip,
            port,
            txt,
            ttl=ttl,
            include_meta_ptr=(ttl > 0),
        )
        return pkt, svc_name, host_fqdn, bind_ip

    @staticmethod
    def _send_multicast_pkt(sock: socket.socket, pkt: bytes, bind_ip: str) -> None:
        targets = ["0.0.0.0"]
        if _is_valid_lan_ipv4(bind_ip):
            targets.insert(0, bind_ip)
        for out_ip in targets:
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(out_ip))
            except OSError:
                pass
            try:
                sock.sendto(pkt, (MDNS_ADDR, MDNS_PORT))
            except OSError:
                pass

    def _responder_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        bound_ok = False
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            except OSError:
                pass
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)

            announce_pkt, svc_name, host_fqdn, bind_ip = self._build_current_packet(ttl=120)
            inst_fqdn_low = f"{svc_name}.{IPERF_MDNS_TYPE}".lower()

            try:
                sock.bind(("", MDNS_PORT))
                for iface_ip in ([bind_ip, "0.0.0.0"] if _is_valid_lan_ipv4(bind_ip) else ["0.0.0.0"]):
                    try:
                        mreq = struct.pack("4s4s", socket.inet_aton(MDNS_ADDR), socket.inet_aton(iface_ip))
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    except OSError:
                        pass
                sock.setblocking(False)
                bound_ok = True
            except OSError:
                # Port busy without SO_REUSEPORT — still send periodic unsolicited announces safely
                bound_ok = False

            self._send_multicast_pkt(sock, announce_pkt, bind_ip)
            last_announce = time.monotonic()

            while not self._stop_ev.is_set():
                if self._dirty_ev.is_set():
                    self._dirty_ev.clear()
                    announce_pkt, svc_name, host_fqdn, bind_ip = self._build_current_packet(ttl=120)
                    inst_fqdn_low = f"{svc_name}.{IPERF_MDNS_TYPE}".lower()
                    with self._lock:
                        cur_port = self._port
                        cur_txt = list(self._txt)
                    self._spawn_avahi_publish(svc_name, cur_port, cur_txt)
                    if bound_ok and _is_valid_lan_ipv4(bind_ip):
                        try:
                            mreq = struct.pack("4s4s", socket.inet_aton(MDNS_ADDR), socket.inet_aton(bind_ip))
                            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                        except OSError:
                            pass
                    self._send_multicast_pkt(sock, announce_pkt, bind_ip)
                    last_announce = time.monotonic()

                if bound_ok:
                    try:
                        rlist, _, _ = select.select([sock], [], [], 0.35)
                    except OSError:
                        bound_ok = False
                        rlist = []
                    if rlist:
                        try:
                            data, addr = sock.recvfrom(4096)
                            parsed = parse_mdns_packet(data)
                            if not parsed["is_response"]:
                                qu_flags = parsed.get("question_qu") or []
                                matched = False
                                qu_wanted = False
                                for idx_q, (qname, _qtype, _qclass) in enumerate(parsed["questions"]):
                                    if qname in (
                                        IPERF_MDNS_TYPE,
                                        "_services._dns-sd._udp.local",
                                        host_fqdn.lower(),
                                        inst_fqdn_low,
                                    ):
                                        matched = True
                                        if idx_q < len(qu_flags) and qu_flags[idx_q]:
                                            qu_wanted = True
                                if matched:
                                    now_r = time.monotonic()
                                    if (now_r - getattr(self, "_last_reply_ts", 0.0)) < 0.1:
                                        continue
                                    self._last_reply_ts = now_r
                                    # RFC 6762 §5.4 / §6.7: unicast reply to ephemeral querier or QU=1
                                    if addr[1] != MDNS_PORT or qu_wanted:
                                        try:
                                            sock.sendto(announce_pkt, addr)
                                        except OSError:
                                            pass
                                    if addr[1] == MDNS_PORT:
                                        self._send_multicast_pkt(sock, announce_pkt, bind_ip)
                        except OSError:
                            pass
                else:
                    self._stop_ev.wait(0.35)

                if (time.monotonic() - last_announce) >= 25.0:
                    self._send_multicast_pkt(sock, announce_pkt, bind_ip)
                    last_announce = time.monotonic()

            # Send RFC 6762 goodbye packet (TTL=0) on clean stop
            goodbye_pkt, _, _, g_bind_ip = self._build_current_packet(ttl=0)
            self._send_multicast_pkt(sock, goodbye_pkt, g_bind_ip)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop_ev.set()
        with self._avahi_lock:
            self._stop_avahi_locked()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.2)
        self._thread = None
        with self._lock:
            self.active = False
            self.service_name = ""


def build_demo_services(scenario: str = "healthy_1g") -> List[DiscoveredService]:
    if scenario == "unpatched_dead":
        return []
    now_str = datetime.now(timezone.utc).strftime("%H:%M:%S")
    return [
        DiscoveredService(
            name="JackTrace-Pocket3",
            service_type="_iperf3._tcp.local",
            protocol="mDNS",
            category="iperf3",
            host="jacktrace-pocket3.local",
            ip="172.24.10.22",
            port=5201,
            txt=["app=jacktrace", "iface=enp1s0", "speed=2500M"],
            is_jacktrace=True,
            last_seen=now_str,
        ),
        DiscoveredService(
            name="Core-iPerf-Bench",
            service_type="_iperf3._tcp.local",
            protocol="mDNS",
            category="iperf3",
            host="core-bench.local",
            ip="172.24.10.5",
            port=5201,
            txt=["speed=10000M"],
            is_jacktrace=False,
            last_seen=now_str,
        ),
        DiscoveredService(
            name="Brother HL-L8360CDW",
            service_type="_ipp._tcp.local",
            protocol="mDNS",
            category="printer",
            host="mfp-studio-01.local",
            ip="172.24.10.64",
            port=631,
            txt=["ty=Brother HL-L8360CDW", "pdl=application/pdf"],
            last_seen=now_str,
        ),
        DiscoveredService(
            name="Axis P3245-LV Lobby Cam",
            service_type="_axis-video._tcp.local",
            protocol="mDNS",
            category="camera",
            host="axis-lobby.local",
            ip="172.24.10.44",
            port=80,
            txt=["macaddress=02:AC:CC:10:44:01", "onvif=true"],
            last_seen=now_str,
        ),
        DiscoveredService(
            name="QNAP TS-464 NAS",
            service_type="_smb._tcp.local",
            protocol="mDNS",
            category="nas",
            host="nas-media-02.local",
            ip="172.24.10.31",
            port=445,
            txt=["model=QNAP-TS464", "smb=3.1.1"],
            last_seen=now_str,
        ),
        DiscoveredService(
            name="Boardroom Apple TV 4K",
            service_type="_airplay._tcp.local",
            protocol="mDNS",
            category="cast",
            host="appletv-conf.local",
            ip="172.24.10.72",
            port=7000,
            txt=["model=AppleTV14,1", "flags=0x44"],
            last_seen=now_str,
        ),
        DiscoveredService(
            name="Reception Chromecast",
            service_type="_googlecast._tcp.local",
            protocol="mDNS",
            category="cast",
            host="cast-reception.local",
            ip="172.24.10.75",
            port=8009,
            txt=["md=Chromecast Ultra", "fn=Reception Display"],
            last_seen=now_str,
        ),
        DiscoveredService(
            name="QNAP MediaServer DLNA",
            service_type="MediaServer:1",
            protocol="SSDP",
            category="nas",
            host="172.24.10.31",
            ip="172.24.10.31",
            port=8200,
            txt=["ST=urn:schemas-upnp-org:device:MediaServer:1"],
            last_seen=now_str,
        ),
    ]


class ServiceDiscoveryManager:
    def __init__(self, on_change: Optional[Callable[[], None]] = None) -> None:
        self._on_change = on_change or (lambda: None)
        self._lock = threading.Lock()
        self.state = ServiceBrowserState()

    def snapshot(self, demo_mode: bool = False, demo_scenario: str = "healthy_1g") -> ServiceBrowserState:
        with self._lock:
            if demo_mode and not self.state.services and self.state.last_scan_at is None:
                svcs = build_demo_services(demo_scenario)
                return ServiceBrowserState(
                    scanning=False,
                    last_scan_at="Demo Discovery" if svcs else None,
                    duration_s=1.2 if svcs else 0.0,
                    total_count=len(svcs),
                    iperf_count=sum(1 for s in svcs if s.category == "iperf3"),
                    services=svcs,
                )
            return self.state.model_copy(deep=True)

    def iperf_servers(self, demo_mode: bool = False, demo_scenario: str = "healthy_1g") -> List[DiscoveredService]:
        snap = self.snapshot(demo_mode=demo_mode, demo_scenario=demo_scenario)
        return [s for s in snap.services if s.category == "iperf3"]

    async def scan_all(
        self,
        demo_mode: bool = False,
        demo_scenario: str = "healthy_1g",
        bind_ip: str = "",
    ) -> ServiceBrowserState:
        with self._lock:
            if self.state.scanning:
                return self.state.model_copy(deep=True)
            self.state.scanning = True
            self.state.error = ""
        self._on_change()

        t0 = time.monotonic()
        try:
            if demo_mode:
                await asyncio.sleep(0.15)
                merged = build_demo_services(demo_scenario)
            else:
                mdns_svcs, ssdp_svcs = await asyncio.gather(
                    asyncio.to_thread(browse_mdns_sync, None, 1.8, bind_ip),
                    asyncio.to_thread(browse_ssdp_sync, 1.8, bind_ip),
                )
                merged = _merge_services(mdns_svcs, ssdp_svcs)
            elapsed = round(time.monotonic() - t0, 2)
            with self._lock:
                self.state = ServiceBrowserState(
                    scanning=False,
                    last_scan_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                    duration_s=elapsed,
                    total_count=len(merged),
                    iperf_count=sum(1 for s in merged if s.category == "iperf3"),
                    error="",
                    services=merged,
                )
        except Exception as exc:
            with self._lock:
                self.state.scanning = False
                self.state.error = str(exc)[:100]
        self._on_change()
        return self.snapshot(demo_mode=demo_mode, demo_scenario=demo_scenario)

    async def discover_iperf_peers(
        self,
        demo_mode: bool = False,
        demo_scenario: str = "healthy_1g",
        bind_ip: str = "",
        exclude_ips: Optional[set] = None,
        exclude_names: Optional[set] = None,
    ) -> List[DiscoveredService]:
        """Fast targeted mDNS discovery for `_iperf3._tcp.local` servers."""
        ex_ips = {ip.strip() for ip in (exclude_ips or set()) if ip and ip != "—"}
        ex_names = {nm.strip().lower() for nm in (exclude_names or set()) if nm}

        def _is_self(svc: DiscoveredService) -> bool:
            if svc.ip in ex_ips and svc.port == 5201:
                return True
            if svc.name.strip().lower() in ex_names:
                return True
            return False

        if demo_mode:
            svcs = build_demo_services(demo_scenario)
            with self._lock:
                if not self.state.services:
                    self.state = ServiceBrowserState(
                        scanning=False,
                        last_scan_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                        duration_s=0.2,
                        total_count=len(svcs),
                        iperf_count=sum(1 for s in svcs if s.category == "iperf3"),
                        services=svcs,
                    )
            self._on_change()
            return [s for s in svcs if s.category == "iperf3" and not _is_self(s)]

        t0 = time.monotonic()
        found = await asyncio.to_thread(
            browse_mdns_sync, [IPERF_MDNS_TYPE, "_jacktrace._tcp.local"], 1.5, bind_ip
        )
        elapsed = round(time.monotonic() - t0, 2)
        with self._lock:
            existing = [s for s in self.state.services if s.category != "iperf3"]
            merged = _merge_services(existing, found)
            self.state.services = merged
            self.state.total_count = len(merged)
            self.state.iperf_count = sum(1 for s in merged if s.category == "iperf3")
            self.state.duration_s = elapsed
            self.state.last_scan_at = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
        self._on_change()
        return [s for s in found if s.category == "iperf3" and not _is_self(s)]
