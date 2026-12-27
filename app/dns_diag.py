"""Per-interface RFC 1035 DNS diagnostics & multi-resolver comparison for JackTrace.

Pure Python (zero external dependencies): supports A, AAAA, PTR, SRV, TXT, CNAME, NS, MX
over interface-bound UDP (`SO_BINDTODEVICE`) with automatic TCP fallback on truncation.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from .models import DnsResolverResult

DNS_RECORD_TYPES: Dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
}

_RCODE_NAMES: Dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def normalize_dns_record_type(rtype: str) -> str:
    clean = (rtype or "A").strip().upper()
    if clean not in DNS_RECORD_TYPES:
        raise ValueError(f"Unsupported DNS record type: {rtype!r}")
    return clean


def normalize_ptr_query(query: str) -> str:
    """Convert raw IPv4/IPv6 strings into reverse-DNS PTR names when needed."""
    cleaned = (query or "").strip().rstrip(".")
    if not cleaned:
        raise ValueError("DNS query cannot be empty")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return ip_obj.reverse_pointer
    except ValueError:
        return cleaned


def normalize_dns_query(query: str, record_type: str) -> Tuple[str, str]:
    """Validate and normalize `(query, record_type)`, converting raw IPs for PTR."""
    norm_type = normalize_dns_record_type(record_type)
    cleaned = (query or "").strip().rstrip(".")
    if not cleaned or len(cleaned) > 253 or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid DNS query: {query!r}")
    if norm_type == "PTR":
        cleaned = normalize_ptr_query(cleaned)
    return cleaned, norm_type


def build_dns_query(qname: str, record_type: str = "A", txid: Optional[int] = None) -> Tuple[bytes, int]:
    """Build a standard recursive RFC 1035 DNS query packet and return `(packet, txid)`."""
    norm_type = normalize_dns_record_type(record_type)
    qtype = DNS_RECORD_TYPES[norm_type]
    tid = (txid if txid is not None else (secrets.randbelow(65535) + 1)) & 0xFFFF
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname_buf = bytearray()
    for label in qname.strip(".").split("."):
        if not label:
            continue
        enc = label.encode("ascii", errors="ignore")[:63]
        if enc:
            qname_buf.append(len(enc))
            qname_buf.extend(enc)
    if not qname_buf:
        raise ValueError(f"Invalid DNS domain name: {qname!r}")
    qname_buf.append(0)
    question = bytes(qname_buf) + struct.pack("!HH", qtype, 1)
    return header + question, tid


def decode_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Decode a wire-format DNS name (following compression pointers safely) -> `(name, next_offset)`."""
    labels: List[str] = []
    n = len(data)
    cur = offset
    next_offset: Optional[int] = None
    jumps = 0

    while cur < n and jumps < 32:
        ln = data[cur]
        if ln == 0:
            if next_offset is None:
                next_offset = cur + 1
            break
        if (ln & 0xC0) == 0xC0:
            if cur + 1 >= n:
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((ln & 0x3F) << 8) | data[cur + 1]
            if next_offset is None:
                next_offset = cur + 2
            cur = ptr
            jumps += 1
            continue
        cur += 1
        if cur + ln > n:
            raise ValueError("Truncated DNS label")
        labels.append(data[cur : cur + ln].decode("utf-8", errors="replace"))
        cur += ln

    if next_offset is None:
        next_offset = min(n, cur + 1)
    return ".".join(labels) or ".", next_offset


def parse_dns_response(data: bytes, expected_txid: int) -> Tuple[str, List[str], Optional[int], bool]:
    """Parse RFC 1035 DNS response -> `(rcode_str, records, min_ttl, truncated)`."""
    if len(data) < 12:
        raise ValueError("Truncated DNS header")
    txid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if txid != (expected_txid & 0xFFFF):
        raise ValueError("DNS transaction ID mismatch")
    if not (flags & 0x8000):
        raise ValueError("Not a DNS response packet")

    tc_flag = bool(flags & 0x0200)
    rcode_num = flags & 0x000F
    rcode_str = _RCODE_NAMES.get(rcode_num, f"RCODE_{rcode_num}")

    off = 12
    for _ in range(qdcount):
        _qn, off = decode_dns_name(data, off)
        off += 4
        if off > len(data):
            raise ValueError("Truncated DNS question")

    records: List[str] = []
    min_ttl: Optional[int] = None
    for _ in range(ancount):
        if off >= len(data):
            break
        _aname, off = decode_dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", data[off : off + 10])
        off += 10
        if off + rdlength > len(data):
            break
        rdata_off = off
        rdata = data[off : off + rdlength]
        off += rdlength

        if min_ttl is None or ttl < min_ttl:
            min_ttl = ttl

        val: Optional[str] = None
        if rtype == 1 and rdlength == 4:  # A
            val = socket.inet_ntoa(rdata)
        elif rtype == 28 and rdlength == 16:  # AAAA
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (2, 5, 12):  # NS, CNAME, PTR
            name_val, _ = decode_dns_name(data, rdata_off)
            val = name_val
        elif rtype == 15 and rdlength >= 3:  # MX
            pref = struct.unpack("!H", rdata[:2])[0]
            exch, _ = decode_dns_name(data, rdata_off + 2)
            val = f"{pref} {exch}"
        elif rtype == 16:  # TXT
            parts: List[str] = []
            t_pos = 0
            while t_pos < len(rdata):
                slen = rdata[t_pos]
                t_pos += 1
                parts.append(rdata[t_pos : t_pos + slen].decode("utf-8", errors="replace"))
                t_pos += slen
            val = "".join(parts)
        elif rtype == 33 and rdlength >= 7:  # SRV
            pri, wgt, port = struct.unpack("!HHH", rdata[:6])
            tgt, _ = decode_dns_name(data, rdata_off + 6)
            val = f"{pri} {wgt} {port} {tgt}"
        else:
            val = f"TYPE{rtype}({rdlength}B)"

        if val and val not in records:
            records.append(val)

    return rcode_str, records, min_ttl, tc_flag


def _bind_iface_if_requested(sock: socket.socket, bind_iface: str) -> None:
    if bind_iface and bind_iface != "—" and os.name != "nt" and hasattr(socket, "SO_BINDTODEVICE"):
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_BINDTODEVICE,
                bind_iface.encode("utf-8") + b"\x00",
            )
        except OSError:
            pass


def query_dns_resolver(
    qname: str,
    record_type: str,
    resolver_ip: str,
    label: str = "Resolver",
    bind_iface: str = "",
    timeout_s: float = 2.0,
) -> DnsResolverResult:
    """Query one DNS resolver over UDP (falling back to TCP if truncated) bound to `bind_iface`."""
    pkt, txid = build_dns_query(qname, record_type)
    t0 = time.monotonic()
    resp_data = b""

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout_s)
        _bind_iface_if_requested(sock, bind_iface)
        sock.sendto(pkt, (resolver_ip, 53))
        resp_data, peer = sock.recvfrom(4096)
        if peer and peer[0] != resolver_ip:
            return DnsResolverResult(
                label=label,
                resolver_ip=resolver_ip,
                status="ERROR",
                error="Unexpected responder IP",
            )
    except socket.timeout:
        return DnsResolverResult(
            label=label,
            resolver_ip=resolver_ip,
            status="TIMEOUT",
            error=f"Timeout ({timeout_s:.1f}s)",
        )
    except OSError as exc:
        return DnsResolverResult(
            label=label,
            resolver_ip=resolver_ip,
            status="ERROR",
            error=str(exc)[:64],
        )
    finally:
        sock.close()

    try:
        rcode, records, min_ttl, truncated = parse_dns_response(resp_data, txid)
        if truncated:
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                deadline = time.monotonic() + timeout_s
                tcp_sock.settimeout(timeout_s)
                _bind_iface_if_requested(tcp_sock, bind_iface)
                tcp_sock.connect((resolver_ip, 53))
                tcp_sock.sendall(struct.pack("!H", len(pkt)) + pkt)
                len_hdr = b""
                while len(len_hdr) < 2:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    tcp_sock.settimeout(max(0.05, rem))
                    part = tcp_sock.recv(2 - len(len_hdr))
                    if not part:
                        break
                    len_hdr += part
                if len(len_hdr) == 2:
                    msg_len = struct.unpack("!H", len_hdr)[0]
                    if 12 <= msg_len <= 16384:
                        chunks: List[bytes] = []
                        got = 0
                        while got < msg_len:
                            rem = deadline - time.monotonic()
                            if rem <= 0:
                                break
                            tcp_sock.settimeout(max(0.05, rem))
                            chunk = tcp_sock.recv(min(4096, msg_len - got))
                            if not chunk:
                                break
                            chunks.append(chunk)
                            got += len(chunk)
                        if got == msg_len:
                            rcode, records, min_ttl, _ = parse_dns_response(b"".join(chunks), txid)
            except OSError:
                pass
            finally:
                tcp_sock.close()

        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        status = rcode if rcode != "NOERROR" else ("EMPTY" if not records else "OK")
        return DnsResolverResult(
            label=label,
            resolver_ip=resolver_ip,
            status=status,
            rtt_ms=rtt_ms,
            ttl=min_ttl,
            records=records,
            error="" if rcode == "NOERROR" else rcode,
        )
    except ValueError as exc:
        return DnsResolverResult(
            label=label,
            resolver_ip=resolver_ip,
            status="ERROR",
            error=str(exc)[:64],
        )


def _build_demo_dns_results(
    qname: str,
    record_type: str,
    system_dns: str,
    custom_resolver: str,
) -> Tuple[List[DnsResolverResult], bool, str]:
    sys_ip = system_dns if system_dns and system_dns != "—" else "172.24.10.5"
    sample_map: Dict[str, Tuple[List[str], int]] = {
        "A": (["142.250.187.206", "142.250.187.174"] if "google" in qname else ["104.26.10.228"], 300),
        "AAAA": (["2a00:1450:4009:824::200e"], 300),
        "PTR": (["dns.google." if "8.8.8.8" in qname else "one.one.one.one."], 3600),
        "SRV": (["10 5 5060 sip-gw.corp.local."], 600),
        "TXT": (['"v=spf1 include:_spf.example.net ~all"'], 1800),
        "MX": (["10 mx1.example.net."], 900),
        "NS": (["ns1.example.net.", "ns2.example.net."], 86400),
        "CNAME": (["edge.example.cdn.net."], 300),
    }
    recs, ttl = sample_map.get(record_type, (["192.0.2.10"], 300))
    targets = [
        ("Interface DNS", sys_ip, 2.4),
        ("Cloudflare", "1.1.1.1", 6.8),
        ("Google", "8.8.8.8", 8.9),
        ("Quad9", "9.9.9.9", 10.2),
    ]
    if custom_resolver and custom_resolver not in {t[1] for t in targets}:
        targets[3] = ("Custom", custom_resolver, 7.5)
    results = [
        DnsResolverResult(label=lbl, resolver_ip=ip, status="OK", rtt_ms=rtt, ttl=ttl, records=list(recs))
        for lbl, ip, rtt in targets
    ]
    return results, True, f"Consistent ({len(recs)} {record_type} record{'s' if len(recs) != 1 else ''} across {len(results)} resolvers)"


def run_dns_comparison(
    query: str,
    record_type: str = "A",
    system_dns: str = "—",
    custom_resolver: str = "",
    bind_iface: str = "",
    demo_mode: bool = False,
) -> Tuple[str, str, List[DnsResolverResult], bool, str]:
    """Run normalized `(qname, record_type)` across interface DNS + public resolvers in parallel."""
    qname, norm_type = normalize_dns_query(query, record_type)
    clean_custom = (custom_resolver or "").strip()
    if clean_custom:
        ip_obj = ipaddress.ip_address(clean_custom)
        if ip_obj.version != 4:
            raise ValueError("Custom resolver must be an IPv4 address")
        if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_link_local:
            raise ValueError(f"Custom resolver '{clean_custom}' is not permitted")

    if demo_mode:
        res, consistent, summary = _build_demo_dns_results(qname, norm_type, system_dns, clean_custom)
        return qname, norm_type, res, consistent, summary

    resolvers: List[Tuple[str, str]] = []
    seen_ips = set()
    sys_clean = (system_dns or "").strip()
    if sys_clean and sys_clean != "—":
        try:
            ip_obj = ipaddress.ip_address(sys_clean)
            if ip_obj.version == 4 and not ip_obj.is_loopback:
                resolvers.append(("Interface DNS", sys_clean))
                seen_ips.add(sys_clean)
        except ValueError:
            pass

    if clean_custom and clean_custom not in seen_ips:
        resolvers.append(("Custom", clean_custom))
        seen_ips.add(clean_custom)

    for lbl, pub_ip in (("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9")):
        if pub_ip not in seen_ips and len(resolvers) < 4:
            resolvers.append((lbl, pub_ip))
            seen_ips.add(pub_ip)

    with ThreadPoolExecutor(max_workers=max(1, len(resolvers))) as pool:
        futs = [
            pool.submit(query_dns_resolver, qname, norm_type, rip, lbl, bind_iface, 2.0)
            for lbl, rip in resolvers
        ]
        results = [f.result() for f in futs]

    ok_sets = [frozenset(r.records) for r in results if r.status == "OK"]
    ok_count = len(ok_sets)
    if ok_count == 0:
        consistent = False
        first_err = next((f"{r.label}: {r.status}" for r in results if r.status != "OK"), "No answer")
        summary = f"No {norm_type} answers ({first_err})"
    elif ok_count == 1:
        consistent = True
        first_ok = next(r for r in results if r.status == "OK")
        summary = f"Answered by {first_ok.label} ({len(first_ok.records)} {norm_type} record{'s' if len(first_ok.records) != 1 else ''})"
    else:
        consistent = len(set(ok_sets)) == 1
        if consistent:
            summary = f"Consistent across {ok_count}/{len(results)} resolvers ({len(ok_sets[0])} {norm_type})"
        else:
            summary = f"Resolver mismatch! Split answers across {ok_count} resolvers"

    return qname, norm_type, results, consistent, summary
