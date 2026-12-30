import asyncio
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import socket
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .models import SnmpPortEntry, SnmpSwitchState
from .port_mapper import extract_trailing_port_number

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SNMP_SETTINGS_PATH = BASE_DIR / "data" / "snmp_settings.json"

_LOGICAL_IF_PREFIXES = (
    "vlan",
    "vl",
    "loopback",
    "lo",
    "null",
    "nu",
    "cpu",
    "mgmt",
    "trk",
    "lag",
    "port-channel",
    "po",
    "bond",
    "br",
    "inband",
    "stack",
    "console",
    "docker",
    "veth",
    "tun",
    "tap",
    "sit",
    "gre",
    "bvi",
    "svi",
    "irb",
)


def _is_logical_if_name(name: str) -> bool:
    """Return True for virtual/logical interfaces excluded from the physical faceplate."""
    low = (name or "").strip().lower()
    if not low or low == "—":
        return True
    for pref in _LOGICAL_IF_PREFIXES:
        if low == pref:
            return True
        if low.startswith(pref):
            rest = low[len(pref) :]
            if rest and (rest[0].isdigit() or rest[0] in ("-", "_", ".", "/", " ")):
                return True
    return False


def build_snmp_port_entries(
    if_map: Dict[int, str],
    ifname_map: Dict[int, str],
    alias_map: Dict[int, Any],
    oper_map: Dict[int, Any],
    admin_map: Dict[int, Any],
    highspeed_map: Dict[int, Any],
    speed_map: Dict[int, Any],
    max_ports: int = 64,
) -> List[SnmpPortEntry]:
    """Build physical switch port entries from MIB-II/IF-MIB walks sorted for faceplate rendering."""
    all_indices = sorted(set(ifname_map.keys()) | set(if_map.keys()))
    entries: List[SnmpPortEntry] = []
    for idx in all_indices:
        name = str(ifname_map.get(idx) or if_map.get(idx) or "").strip()
        descr = str(if_map.get(idx) or "").strip()
        if _is_logical_if_name(name) or (descr and _is_logical_if_name(descr)):
            continue
        pnum = extract_trailing_port_number(name, descr)
        alias_raw = alias_map.get(idx)
        alias_str = str(alias_raw).strip()[:64] if alias_raw is not None else ""
        oper_val = oper_map.get(idx)
        admin_val = admin_map.get(idx)
        oper_up = oper_val == 1
        admin_down = admin_val == 2

        spd_mbps: Optional[int] = None
        hs = highspeed_map.get(idx)
        if isinstance(hs, int) and hs > 0:
            spd_mbps = hs
        else:
            sp = speed_map.get(idx)
            if isinstance(sp, int) and sp >= 1_000_000:
                spd_mbps = sp // 1_000_000

        entries.append(
            SnmpPortEntry(
                if_index=idx,
                port_number=pnum,
                if_name=name or descr or f"if{idx}",
                if_alias=alias_str,
                oper_up=oper_up,
                admin_down=admin_down,
                speed_mbps=spd_mbps,
            )
        )

    entries.sort(key=lambda e: (e.port_number if e.port_number is not None else 9999, e.if_index))
    return entries[:max_ports]


def decode_fdb_mac_from_suffix(suffix: str) -> Optional[str]:
    """Decode MAC address from BRIDGE-MIB (a.b.c.d.e.f) or Q-BRIDGE-MIB (vlan.a.b.c.d.e.f) OID suffix."""
    parts = [p for p in (suffix or "").strip(".").split(".") if p]
    if len(parts) < 6:
        return None
    tail = parts[-6:]
    octets: List[int] = []
    for p in tail:
        if not p.isdigit():
            return None
        v = int(p)
        if v < 0 or v > 255:
            return None
        octets.append(v)
    return ":".join(f"{o:02X}" for o in octets)


def extract_fdb_macs_for_if_index(
    base_port_if_map: Dict[int, Any],
    fdb_suffix_port_map: Dict[str, Any],
    target_if_index: int,
    max_macs: int = 16,
) -> List[str]:
    """Extract learned MAC addresses associated with target_if_index from BRIDGE/Q-BRIDGE FDB maps."""
    bridge_ports = {
        int(bp)
        for bp, if_idx in base_port_if_map.items()
        if isinstance(if_idx, int) and if_idx == target_if_index
    }
    if not bridge_ports:
        return []
    macs: set[str] = set()
    for suffix, bp_val in fdb_suffix_port_map.items():
        if isinstance(bp_val, int) and bp_val in bridge_ports:
            mac = decode_fdb_mac_from_suffix(suffix)
            if mac:
                macs.add(mac)
    return sorted(macs)[:max_macs]


def _enc_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    chunks: List[int] = []
    n = length
    while n > 0:
        chunks.append(n & 0xFF)
        n >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks)]) + bytes(chunks)


def _dec_len(buf: bytes, idx: int) -> Tuple[int, int]:
    if idx >= len(buf):
        raise ValueError("Truncated BER length")
    first = buf[idx]
    idx += 1
    if (first & 0x80) == 0:
        return first, idx
    num_bytes = first & 0x7F
    if num_bytes == 0 or idx + num_bytes > len(buf):
        raise ValueError("Invalid BER extended length")
    val = int.from_bytes(buf[idx : idx + num_bytes], "big")
    return val, idx + num_bytes


def _enc_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(value)) + value


def _enc_int(val: int) -> bytes:
    if val == 0:
        return _enc_tlv(0x02, b"\x00")
    raw: List[int] = []
    v = val
    negative = v < 0
    while True:
        raw.append(v & 0xFF)
        v >>= 8
        if (not negative and v == 0 and (raw[-1] & 0x80) == 0) or (
            negative and v == -1 and (raw[-1] & 0x80) != 0
        ):
            break
    raw.reverse()
    return _enc_tlv(0x02, bytes(raw))


def encode_oid(oid_str: str) -> bytes:
    """Encode a dotted OID string (e.g. '1.3.6.1.2.1.1.1.0') into an ASN.1 BER OID TLV."""
    parts = [int(x) for x in oid_str.strip().lstrip(".").split(".") if x != ""]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid_str!r}")
    out = bytearray([40 * parts[0] + parts[1]])
    for arc in parts[2:]:
        if arc < 0:
            raise ValueError(f"Negative OID arc in {oid_str!r}")
        if arc == 0:
            out.append(0)
            continue
        subs: List[int] = []
        v = arc
        while v > 0:
            subs.append(v & 0x7F)
            v >>= 7
        subs.reverse()
        for i, b in enumerate(subs):
            out.append(b | (0x80 if i < len(subs) - 1 else 0))
    return _enc_tlv(0x06, bytes(out))


def decode_oid(raw: bytes) -> str:
    """Decode either a BER OID TLV (starting with 0x06) or raw OID value bytes into dotted string."""
    if not raw:
        return ""
    val = raw
    if raw[0] == 0x06 and len(raw) >= 2:
        ln, start = _dec_len(raw, 1)
        if start + ln <= len(raw):
            val = raw[start : start + ln]
    if not val:
        return ""
    arcs = [val[0] // 40, val[0] % 40]
    cur = 0
    for b in val[1:]:
        cur = (cur << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(cur)
            cur = 0
    return ".".join(str(a) for a in arcs)


def _dec_tlv(buf: bytes, idx: int) -> Tuple[int, bytes, int]:
    if idx >= len(buf):
        raise ValueError("Truncated BER TLV")
    tag = buf[idx]
    ln, val_start = _dec_len(buf, idx + 1)
    val_end = val_start + ln
    if val_end > len(buf):
        raise ValueError("Truncated BER value")
    return tag, buf[val_start:val_end], val_end


def _dec_ber_value(tag: int, val: bytes) -> Any:
    if tag == 0x02:  # Signed INTEGER
        return int.from_bytes(val, "big", signed=True) if val else 0
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge32, TimeTicks, Counter64
        return int.from_bytes(val, "big", signed=False) if val else 0
    if tag == 0x04:  # OCTET STRING
        return val.decode("utf-8", errors="replace").strip("\x00 ")
    if tag == 0x06:  # OBJECT IDENTIFIER
        return decode_oid(val)
    if tag in (0x05, 0x80, 0x81, 0x82):  # NULL, noSuchObject, noSuchInstance, endOfMibView
        return None
    return val


def encode_snmp_v2c_request(
    community: str,
    oids: List[str],
    req_id: int = 1,
    pdu_tag: int = 0xA0,
    version: int = 1,
) -> bytes:
    """Build an SNMPv1 (version=0) or SNMPv2c (version=1) GET (0xA0) or GETNEXT (0xA1) packet."""
    vbs = b"".join(_enc_tlv(0x30, encode_oid(oid) + b"\x05\x00") for oid in oids)
    vb_list = _enc_tlv(0x30, vbs)
    pdu_body = _enc_int(req_id) + _enc_int(0) + _enc_int(0) + vb_list
    pdu = _enc_tlv(pdu_tag, pdu_body)
    comm_tlv = _enc_tlv(0x04, community.encode("utf-8"))
    msg_body = _enc_int(version) + comm_tlv + pdu  # 0 -> SNMPv1, 1 -> SNMPv2c
    return _enc_tlv(0x30, msg_body)


def encode_snmp_v2c_getbulk_request(
    community: str,
    oids: List[str],
    req_id: int = 1,
    non_repeaters: int = 0,
    max_repetitions: int = 16,
) -> bytes:
    """Build an SNMPv2c GETBULK (0xA5) packet with non-repeaters and max-repetitions."""
    vbs = b"".join(_enc_tlv(0x30, encode_oid(oid) + b"\x05\x00") for oid in oids)
    vb_list = _enc_tlv(0x30, vbs)
    pdu_body = (
        _enc_int(req_id)
        + _enc_int(max(0, non_repeaters))
        + _enc_int(max(1, max_repetitions))
        + vb_list
    )
    pdu = _enc_tlv(0xA5, pdu_body)
    comm_tlv = _enc_tlv(0x04, community.encode("utf-8"))
    msg_body = _enc_int(1) + comm_tlv + pdu
    return _enc_tlv(0x30, msg_body)


def decode_snmp_v2c_response(data: bytes) -> Tuple[int, int, int, List[Tuple[str, Any]]]:
    """Decode an SNMPv2c GetResponse packet into (req_id, err_status, err_index, [(oid, value)])."""
    tag, msg_body, _ = _dec_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("Expected SNMP SEQUENCE")
    pos = 0
    _, _ver, pos = _dec_tlv(msg_body, pos)
    _, _comm, pos = _dec_tlv(msg_body, pos)
    pdu_tag, pdu_body, _ = _dec_tlv(msg_body, pos)
    if pdu_tag != 0xA2:
        raise ValueError(f"Expected GetResponse PDU (0xA2), got 0x{pdu_tag:02x}")

    ppos = 0
    t_req, v_req, ppos = _dec_tlv(pdu_body, ppos)
    req_id = _dec_ber_value(t_req, v_req)
    t_err, v_err, ppos = _dec_tlv(pdu_body, ppos)
    err_status = _dec_ber_value(t_err, v_err)
    t_idx, v_idx, ppos = _dec_tlv(pdu_body, ppos)
    err_index = _dec_ber_value(t_idx, v_idx)
    _, vbl_body, _ = _dec_tlv(pdu_body, ppos)

    pairs: List[Tuple[str, Any]] = []
    vpos = 0
    while vpos < len(vbl_body):
        _, vb_body, vpos = _dec_tlv(vbl_body, vpos)
        _, oid_raw, bpos = _dec_tlv(vb_body, 0)
        v_tag, v_raw, _ = _dec_tlv(vb_body, bpos)
        pairs.append((decode_oid(oid_raw), _dec_ber_value(v_tag, v_raw)))

    return req_id, err_status, err_index, pairs


def format_timeticks(ticks: Optional[int]) -> str:
    if ticks is None:
        return "—"
    total_sec = max(0, int(ticks) // 100)
    days, rem = divmod(total_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m {secs}s"


def _snmp_udp_roundtrip(sock: socket.socket, ip: str, community: str, oids: List[str], pdu_tag: int) -> List[Tuple[str, Any]]:
    req_id = secrets.randbelow(998999) + 1000
    pkt = encode_snmp_v2c_request(community, oids, req_id=req_id, pdu_tag=pdu_tag)
    sock.sendto(pkt, (ip, 161))
    data, peer = sock.recvfrom(4096)
    if peer and peer[0] != ip:
        raise ValueError("SNMP response from unexpected peer IP")
    rid, _err_s, _err_i, pairs = decode_snmp_v2c_response(data)
    if rid != req_id:
        raise ValueError("SNMP response request-id mismatch")
    return pairs


def _snmp_getbulk_roundtrip(
    sock: socket.socket,
    ip: str,
    community: str,
    oids: List[str],
    non_repeaters: int = 0,
    max_repetitions: int = 16,
) -> Tuple[int, List[Tuple[str, Any]]]:
    req_id = secrets.randbelow(998999) + 1000
    pkt = encode_snmp_v2c_getbulk_request(
        community,
        oids,
        req_id=req_id,
        non_repeaters=non_repeaters,
        max_repetitions=max_repetitions,
    )
    sock.sendto(pkt, (ip, 161))
    data, peer = sock.recvfrom(8192)
    if peer and peer[0] != ip:
        raise ValueError("SNMP response from unexpected peer IP")
    rid, err_s, _err_i, pairs = decode_snmp_v2c_response(data)
    if rid != req_id:
        raise ValueError("SNMP response request-id mismatch")
    return err_s, pairs


def _snmp_walk_table(
    sock: socket.socket,
    ip: str,
    community: str,
    base_oid: str,
    max_entries: int = 64,
    max_repetitions: int = 16,
) -> Tuple[Dict[int, Any], str]:
    """Walk an SNMP table using GETBULK (0xA5) with transparent GETNEXT (0xA1) fallback."""
    prefix = base_oid.rstrip(".") + "."
    out: Dict[int, Any] = {}
    cur_oid = base_oid
    fallback_to_getnext = False

    for _ in range(max_entries):
        try:
            err_s, pairs = _snmp_getbulk_roundtrip(
                sock,
                ip,
                community,
                [cur_oid],
                non_repeaters=0,
                max_repetitions=max_repetitions,
            )
            if err_s != 0 or not pairs:
                fallback_to_getnext = not out
                break
        except (ValueError, socket.timeout, OSError):
            if not out:
                fallback_to_getnext = True
            break

        done = False
        advanced = False
        for r_oid, r_val in pairs:
            if r_val is None or not r_oid.startswith(prefix):
                done = True
                break
            try:
                if_idx = int(r_oid.rsplit(".", 1)[-1])
                out[if_idx] = r_val
            except ValueError:
                pass
            if r_oid != cur_oid:
                cur_oid = r_oid
                advanced = True
            if len(out) >= max_entries:
                done = True
                break
        if done or not advanced:
            break

    if fallback_to_getnext:
        cur_oid = base_oid
        for _ in range(max_entries):
            nxt = _snmp_udp_roundtrip(sock, ip, community, [cur_oid], 0xA1)
            if not nxt:
                break
            r_oid, r_val = nxt[0]
            if r_val is None or not r_oid.startswith(prefix) or r_oid == cur_oid:
                break
            try:
                if_idx = int(r_oid.rsplit(".", 1)[-1])
                out[if_idx] = r_val
            except ValueError:
                pass
            cur_oid = r_oid
        return out, "GETNEXT"

    return out, "GETBULK"


# ============================================================
# PURE-PYTHON FIPS-197 AES-128 & SNMPv3 USM (RFC 3414 / 3826 / 7860)
# ============================================================

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _aes128_expand_key(key: bytes) -> List[List[int]]:
    if len(key) != 16:
        raise ValueError("AES-128 requires a 16-byte key")
    w = list(key)
    for r in range(10):
        t0, t1, t2, t3 = w[-4], w[-3], w[-2], w[-1]
        t0, t1, t2, t3 = _AES_SBOX[t1] ^ _AES_RCON[r], _AES_SBOX[t2], _AES_SBOX[t3], _AES_SBOX[t0]
        base = len(w) - 16
        w.extend((w[base] ^ t0, w[base + 1] ^ t1, w[base + 2] ^ t2, w[base + 3] ^ t3))
        for _ in range(3):
            b = len(w) - 16
            w.extend((w[b] ^ w[-4], w[b + 1] ^ w[-3], w[b + 2] ^ w[-2], w[b + 3] ^ w[-1]))
    return [w[i * 16 : (i + 1) * 16] for i in range(11)]


def _aes128_encrypt_block(round_keys: List[List[int]], block: bytes) -> bytes:
    st = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 11):
        # SubBytes + ShiftRows
        s = [
            _AES_SBOX[st[0]], _AES_SBOX[st[5]], _AES_SBOX[st[10]], _AES_SBOX[st[15]],
            _AES_SBOX[st[4]], _AES_SBOX[st[9]], _AES_SBOX[st[14]], _AES_SBOX[st[3]],
            _AES_SBOX[st[8]], _AES_SBOX[st[13]], _AES_SBOX[st[2]], _AES_SBOX[st[7]],
            _AES_SBOX[st[12]], _AES_SBOX[st[1]], _AES_SBOX[st[6]], _AES_SBOX[st[11]],
        ]
        if rnd < 10:
            # MixColumns
            m: List[int] = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                m[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                m[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                m[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                m[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = m
        rk = round_keys[rnd]
        st = [s[i] ^ rk[i] for i in range(16)]
    return bytes(st)


def aes128_cfb_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt `plaintext` with AES-128-CFB128 (RFC 3826)."""
    if len(iv) != 16:
        raise ValueError("AES-128-CFB requires a 16-byte IV")
    rkeys = _aes128_expand_key(key[:16])
    feedback = iv
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        chunk = plaintext[i : i + 16]
        ks = _aes128_encrypt_block(rkeys, feedback)
        cblock = bytes(b ^ k for b, k in zip(chunk, ks))
        out.extend(cblock)
        if len(cblock) == 16:
            feedback = cblock
    return bytes(out)


def aes128_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt `ciphertext` with AES-128-CFB128 (RFC 3826)."""
    if len(iv) != 16:
        raise ValueError("AES-128-CFB requires a 16-byte IV")
    rkeys = _aes128_expand_key(key[:16])
    feedback = iv
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        chunk = ciphertext[i : i + 16]
        ks = _aes128_encrypt_block(rkeys, feedback)
        pblock = bytes(b ^ k for b, k in zip(chunk, ks))
        out.extend(pblock)
        if len(chunk) == 16:
            feedback = chunk
    return bytes(out)


def _auth_proto_spec(auth_proto: str) -> Tuple[Any, int]:
    p = (auth_proto or "SHA").strip().upper()
    if p == "MD5":
        return hashlib.md5, 12
    if p == "SHA256":
        return hashlib.sha256, 24
    return hashlib.sha1, 12


def snmpv3_password_to_key(password: str, auth_proto: str = "SHA") -> bytes:
    """Derive SNMPv3 Ku from passphrase per RFC 3414 Section A.2.1."""
    if not password:
        return b""
    hash_fn, _ = _auth_proto_spec(auth_proto)
    pw_bytes = password.encode("utf-8")
    expanded = (pw_bytes * ((1048576 // len(pw_bytes)) + 1))[:1048576]
    return hash_fn(expanded).digest()


def snmpv3_localize_key(password: str, engine_id: bytes, auth_proto: str = "SHA") -> bytes:
    """Derive localized SNMPv3 Kul from passphrase and authoritative EngineID."""
    if not password or not engine_id:
        return b""
    hash_fn, _ = _auth_proto_spec(auth_proto)
    ku = snmpv3_password_to_key(password, auth_proto)
    return hash_fn(ku + engine_id + ku).digest()


def _snmp_v3_header_and_usm(
    msg_id: int,
    flags: int,
    engine_id: bytes,
    engine_boots: int,
    engine_time: int,
    username: str,
    auth_params: bytes,
    priv_params: bytes,
    scoped_pdu_field: bytes,
) -> Tuple[bytes, int]:
    """Assemble SNMPv3 packet and return `(raw_bytes, auth_params_value_offset)`."""
    header_data = _enc_tlv(
        0x30,
        _enc_int(msg_id)
        + _enc_int(65507)
        + _enc_tlv(0x04, bytes([flags]))
        + _enc_int(3),  # USM Security Model
    )
    usm_prefix = (
        _enc_tlv(0x04, engine_id)
        + _enc_int(engine_boots)
        + _enc_int(engine_time)
        + _enc_tlv(0x04, username.encode("utf-8"))
    )
    auth_tlv = _enc_tlv(0x04, auth_params)
    auth_hdr_len = 1 + len(_enc_len(len(auth_params)))
    usm_seq_body = usm_prefix + auth_tlv + _enc_tlv(0x04, priv_params)
    sec_params_inner = _enc_tlv(0x30, usm_seq_body)
    sec_params_tlv = _enc_tlv(0x04, sec_params_inner)

    msg_body = _enc_int(3) + header_data + sec_params_tlv + scoped_pdu_field
    full_msg = _enc_tlv(0x30, msg_body)

    # Exact offset of auth_params value bytes inside full_msg
    outer_hdr = 1 + len(_enc_len(len(msg_body)))
    sp_hdr = 1 + len(_enc_len(len(sec_params_inner)))
    inner_hdr = 1 + len(_enc_len(len(usm_seq_body)))
    auth_val_offset = outer_hdr + len(_enc_int(3)) + len(header_data) + sp_hdr + inner_hdr + len(usm_prefix) + auth_hdr_len
    return full_msg, auth_val_offset


def encode_snmp_v3_discovery(msg_id: int = 1) -> bytes:
    """Build an unauthenticated SNMPv3 EngineID discovery packet (RFC 5343 / RFC 3414)."""
    pdu = _enc_tlv(0xA0, _enc_int(msg_id) + _enc_int(0) + _enc_int(0) + _enc_tlv(0x30, b""))
    scoped_pdu = _enc_tlv(0x30, _enc_tlv(0x04, b"") + _enc_tlv(0x04, b"") + pdu)
    pkt, _ = _snmp_v3_header_and_usm(
        msg_id=msg_id,
        flags=0x04,  # reportable
        engine_id=b"",
        engine_boots=0,
        engine_time=0,
        username="",
        auth_params=b"",
        priv_params=b"",
        scoped_pdu_field=scoped_pdu,
    )
    return pkt


def _dec_tlv_with_val_offset(buf: bytes, offset: int) -> Tuple[int, bytes, int, int]:
    """Decode DER/BER TLV returning `(tag, value_bytes, value_start_offset, next_offset)`."""
    if offset + 2 > len(buf):
        raise ValueError("Truncated BER TLV")
    tag = buf[offset]
    l_byte = buf[offset + 1]
    pos = offset + 2
    if l_byte < 0x80:
        length = l_byte
    else:
        n_bytes = l_byte & 0x7F
        if n_bytes == 0 or pos + n_bytes > len(buf):
            raise ValueError("Invalid BER length")
        length = int.from_bytes(buf[pos : pos + n_bytes], "big")
        pos += n_bytes
    if pos + length > len(buf):
        raise ValueError("Truncated BER value")
    return tag, buf[pos : pos + length], pos, pos + length


def _decode_snmp_v3_envelope_with_offset(
    data: bytes,
) -> Tuple[int, bytes, int, int, bytes, int, bytes, bytes]:
    """Decode outer SNMPv3 envelope including exact byte offset of `msgAuthenticationParameters`."""
    tag, msg_body, msg_off, _ = _dec_tlv_with_val_offset(data, 0)
    if tag != 0x30:
        raise ValueError("Expected SNMPv3 outer SEQUENCE")
    pos = 0
    t_v, v_v, _, pos = _dec_tlv_with_val_offset(msg_body, pos)
    if _dec_ber_value(t_v, v_v) != 3:
        raise ValueError("Expected SNMPv3 version=3")
    _ht, hdr_body, _, pos = _dec_tlv_with_val_offset(msg_body, pos)
    hpos = 0
    _, _, _, hpos = _dec_tlv_with_val_offset(hdr_body, hpos)  # msgID
    _, _, _, hpos = _dec_tlv_with_val_offset(hdr_body, hpos)  # msgMaxSize
    _, v_flags, _, hpos = _dec_tlv_with_val_offset(hdr_body, hpos)
    flags = v_flags[0] if v_flags else 0

    _, sec_octets, sec_val_off, pos = _dec_tlv_with_val_offset(msg_body, pos)
    _, usm_body, usm_val_off, _ = _dec_tlv_with_val_offset(sec_octets, 0)
    upos = 0
    _, eng_id, _, upos = _dec_tlv_with_val_offset(usm_body, upos)
    t_b, v_b, _, upos = _dec_tlv_with_val_offset(usm_body, upos)
    t_t, v_t, _, upos = _dec_tlv_with_val_offset(usm_body, upos)
    boots = int(_dec_ber_value(t_b, v_b) or 0)
    eng_time = int(_dec_ber_value(t_t, v_t) or 0)
    _, _uname, _, upos = _dec_tlv_with_val_offset(usm_body, upos)
    _, auth_p, auth_rel_off, upos = _dec_tlv_with_val_offset(usm_body, upos)
    _, priv_p, _, _ = _dec_tlv_with_val_offset(usm_body, upos)

    auth_abs_off = msg_off + sec_val_off + usm_val_off + auth_rel_off
    scoped_raw = msg_body[pos:]
    return flags, eng_id, boots, eng_time, auth_p, auth_abs_off, priv_p, scoped_raw


def _decode_snmp_v3_envelope(data: bytes) -> Tuple[int, bytes, int, int, bytes, bytes, bytes]:
    """Decode outer SNMPv3 envelope -> `(flags, engine_id, boots, time_s, auth_params, priv_params, scoped_raw)`."""
    flags, eng_id, boots, eng_time, auth_p, _auth_off, priv_p, scoped_raw = _decode_snmp_v3_envelope_with_offset(data)
    return flags, eng_id, boots, eng_time, auth_p, priv_p, scoped_raw


def decode_snmp_v3_report(data: bytes) -> Tuple[bytes, int, int]:
    """Extract `(engine_id, engine_boots, engine_time)` from an SNMPv3 discovery Report response."""
    _flags, eng_id, boots, eng_time, _ap, _pp, _sr = _decode_snmp_v3_envelope(data)
    return eng_id, boots, eng_time


def encode_snmp_v3_request(
    username: str,
    oids: List[str],
    engine_id: bytes,
    engine_boots: int,
    engine_time: int,
    sec_level: str = "authPriv",
    auth_proto: str = "SHA",
    auth_pass: str = "",
    priv_proto: str = "AES",
    priv_pass: str = "",
    req_id: int = 1,
    pdu_tag: int = 0xA0,
    max_repetitions: int = 16,
    salt: Optional[bytes] = None,
) -> bytes:
    """Encode an authenticated/encrypted SNMPv3 USM request (GET/GETNEXT/GETBULK)."""
    vbs = b"".join(_enc_tlv(0x30, encode_oid(oid) + b"\x05\x00") for oid in oids)
    vb_list = _enc_tlv(0x30, vbs)
    if pdu_tag == 0xA5:
        pdu_body = _enc_int(req_id) + _enc_int(0) + _enc_int(max(1, max_repetitions)) + vb_list
    else:
        pdu_body = _enc_int(req_id) + _enc_int(0) + _enc_int(0) + vb_list
    pdu = _enc_tlv(pdu_tag, pdu_body)
    scoped_pdu = _enc_tlv(0x30, _enc_tlv(0x04, engine_id) + _enc_tlv(0x04, b"") + pdu)

    use_auth = sec_level in ("authNoPriv", "authPriv")
    use_priv = sec_level == "authPriv"
    if use_priv and not use_auth:
        raise ValueError("authPriv requires authentication enabled")

    flags = 0x04 | (0x01 if use_auth else 0) | (0x02 if use_priv else 0)
    priv_params = b""
    scoped_field = scoped_pdu
    if use_priv:
        priv_kul = snmpv3_localize_key(priv_pass, engine_id, auth_proto)
        if len(priv_kul) < 16:
            raise ValueError("SNMPv3 privacy key derivation failed")
        salt8 = salt if (salt is not None and len(salt) == 8) else secrets.token_bytes(8)
        priv_params = salt8
        iv = struct.pack("!II", engine_boots & 0xFFFFFFFF, engine_time & 0xFFFFFFFF) + salt8
        enc_scoped = aes128_cfb_encrypt(priv_kul[:16], iv, scoped_pdu)
        scoped_field = _enc_tlv(0x04, enc_scoped)

    auth_params = b""
    hash_fn, mac_len = _auth_proto_spec(auth_proto)
    if use_auth:
        auth_params = b"\x00" * mac_len

    pkt, auth_off = _snmp_v3_header_and_usm(
        msg_id=req_id,
        flags=flags,
        engine_id=engine_id,
        engine_boots=engine_boots,
        engine_time=engine_time,
        username=username,
        auth_params=auth_params,
        priv_params=priv_params,
        scoped_pdu_field=scoped_field,
    )
    if use_auth:
        auth_kul = snmpv3_localize_key(auth_pass, engine_id, auth_proto)
        if not auth_kul:
            raise ValueError("SNMPv3 auth passphrase required")
        mac = hmac.new(auth_kul, pkt, hash_fn).digest()[:mac_len]
        buf = bytearray(pkt)
        buf[auth_off : auth_off + mac_len] = mac
        pkt = bytes(buf)
    return pkt


def decode_snmp_v3_response(
    data: bytes,
    sec_level: str = "authPriv",
    auth_proto: str = "SHA",
    auth_pass: str = "",
    priv_proto: str = "AES",
    priv_pass: str = "",
) -> Tuple[int, int, int, List[Tuple[str, Any]], int]:
    """Decode/verify/decrypt SNMPv3 response -> `(req_id, err_status, err_index, pairs, pdu_tag)`."""
    flags, eng_id, boots, eng_time, auth_p, auth_off, priv_p, scoped_raw = _decode_snmp_v3_envelope_with_offset(data)

    if sec_level in ("authNoPriv", "authPriv"):
        if (flags & 0x01) == 0:
            raise ValueError("SNMPv3 response downgraded: authFlag not set")
        hash_fn, mac_len = _auth_proto_spec(auth_proto)
        if not auth_pass or len(auth_p) != mac_len:
            raise ValueError("SNMPv3 response missing valid authentication parameters")
        auth_kul = snmpv3_localize_key(auth_pass, eng_id, auth_proto)
        zeroed = data[:auth_off] + (b"\x00" * mac_len) + data[auth_off + mac_len :]
        exp_mac = hmac.new(auth_kul, zeroed, hash_fn).digest()[:mac_len]
        if not hmac.compare_digest(auth_p, exp_mac):
            raise ValueError("SNMPv3 response HMAC verification failed")

    st_tag, st_val, _ = _dec_tlv(scoped_raw, 0)
    if sec_level == "authPriv":
        if (flags & 0x02) == 0 or st_tag != 0x04:
            raise ValueError("SNMPv3 response downgraded: expected encrypted scopedPDU")
    if (flags & 0x02) or st_tag == 0x04:
        if len(priv_p) != 8 or not priv_pass:
            raise ValueError("Encrypted SNMPv3 response missing salt or priv passphrase")
        priv_kul = snmpv3_localize_key(priv_pass, eng_id, auth_proto)
        iv = struct.pack("!II", boots & 0xFFFFFFFF, eng_time & 0xFFFFFFFF) + priv_p
        scoped_plain = aes128_cfb_decrypt(priv_kul[:16], iv, st_val)
        _, scoped_body, _ = _dec_tlv(scoped_plain, 0)
    else:
        scoped_body = st_val

    spos = 0
    _, _ctx_eng, spos = _dec_tlv(scoped_body, spos)
    _, _ctx_name, spos = _dec_tlv(scoped_body, spos)
    pdu_tag, pdu_body, _ = _dec_tlv(scoped_body, spos)

    ppos = 0
    t_req, v_req, ppos = _dec_tlv(pdu_body, ppos)
    req_id = _dec_ber_value(t_req, v_req)
    t_err, v_err, ppos = _dec_tlv(pdu_body, ppos)
    err_status = _dec_ber_value(t_err, v_err)
    t_idx, v_idx, ppos = _dec_tlv(pdu_body, ppos)
    err_index = _dec_ber_value(t_idx, v_idx)
    _, vbl_body, _ = _dec_tlv(pdu_body, ppos)

    pairs: List[Tuple[str, Any]] = []
    vpos = 0
    while vpos < len(vbl_body):
        _, vb_body, vpos = _dec_tlv(vbl_body, vpos)
        _, oid_raw, bpos = _dec_tlv(vb_body, 0)
        v_tag, v_raw, _ = _dec_tlv(vb_body, bpos)
        pairs.append((decode_oid(oid_raw), _dec_ber_value(v_tag, v_raw)))

    return req_id, err_status, err_index, pairs, pdu_tag


def _match_if_descr(if_map: Dict[int, str], port_id: str, port_number: Optional[int]) -> Tuple[Optional[int], str]:
    if not if_map:
        return None, "—"
    pid_low = (port_id or "").strip().lower()
    for idx, descr in if_map.items():
        if pid_low and pid_low == descr.strip().lower():
            return idx, descr
    if pid_low:
        for idx, descr in if_map.items():
            d_low = descr.strip().lower()
            if pid_low in d_low or (pid_low.startswith("gi") and pid_low[2:] in d_low):
                return idx, descr
    if port_number is not None:
        pat = re.compile(rf"(?:^|[/:.\s]|port\s*)0*{port_number}$", re.IGNORECASE)
        for idx, descr in if_map.items():
            if pat.search(descr.strip()):
                return idx, descr
    return None, "—"


class SnmpSwitchManager:
    def __init__(
        self,
        on_change: Optional[Callable[[], None]] = None,
        settings_path: Path = DEFAULT_SNMP_SETTINGS_PATH,
    ) -> None:
        self._on_change = on_change or (lambda: None)
        self._settings_path = Path(settings_path)
        cfg = self._load_settings()
        self._community = cfg["community"]
        self._version = cfg["version"]
        self._v3_username = cfg["v3_username"]
        self._v3_sec_level = cfg["v3_sec_level"]
        self._v3_auth_proto = cfg["v3_auth_proto"]
        self._v3_auth_pass = cfg["v3_auth_pass"]
        self._v3_priv_proto = cfg["v3_priv_proto"]
        self._v3_priv_pass = cfg["v3_priv_pass"]
        self.state = SnmpSwitchState(
            version=self._version,
            community="",
            has_community=bool(self._community),
            v3_username=self._v3_username,
            v3_sec_level=self._v3_sec_level,
            v3_auth_proto=self._v3_auth_proto,
            v3_priv_proto=self._v3_priv_proto,
            has_auth_pass=bool(self._v3_auth_pass),
            has_priv_pass=bool(self._v3_priv_pass),
        )

    def _load_settings(self) -> Dict[str, str]:
        defaults = {
            "version": "v2c",
            "community": "public",
            "v3_username": "",
            "v3_sec_level": "authPriv",
            "v3_auth_proto": "SHA",
            "v3_auth_pass": "",
            "v3_priv_proto": "AES",
            "v3_priv_pass": "",
        }
        try:
            if self._settings_path.is_file():
                data = json.loads(self._settings_path.read_text(encoding="utf-8"))
                comm = str(data.get("community", "")).strip()
                if comm:
                    defaults["community"] = comm[:32]
                ver = str(data.get("version", "v2c")).strip().lower()
                if ver in ("v2c", "v3"):
                    defaults["version"] = ver
                defaults["v3_username"] = str(data.get("v3_username", "")).strip()[:64]
                sec = str(data.get("v3_sec_level", "authPriv")).strip()
                if sec in ("noAuthNoPriv", "authNoPriv", "authPriv"):
                    defaults["v3_sec_level"] = sec
                ap = str(data.get("v3_auth_proto", "SHA")).strip().upper()
                if ap in ("MD5", "SHA", "SHA256"):
                    defaults["v3_auth_proto"] = ap
                pp = str(data.get("v3_priv_proto", "AES")).strip().upper()
                if pp == "AES":
                    defaults["v3_priv_proto"] = pp
                defaults["v3_auth_pass"] = str(data.get("v3_auth_pass", ""))[:128]
                defaults["v3_priv_pass"] = str(data.get("v3_priv_pass", ""))[:128]
        except Exception:
            pass
        return defaults

    def _save_settings(
        self,
        comm: Optional[str],
        version: str = "v2c",
        v3_username: Optional[str] = None,
        v3_sec_level: Optional[str] = None,
        v3_auth_proto: Optional[str] = None,
        v3_auth_pass: Optional[str] = None,
        v3_priv_proto: Optional[str] = None,
        v3_priv_pass: Optional[str] = None,
    ) -> None:
        if comm is not None and comm.strip() != "":
            self._community = comm.strip()[:32]
        elif not self._community:
            self._community = "public"
        self._version = version if version in ("v2c", "v3") else "v2c"
        if v3_username is not None:
            self._v3_username = v3_username.strip()[:64]
        if v3_sec_level in ("noAuthNoPriv", "authNoPriv", "authPriv"):
            self._v3_sec_level = str(v3_sec_level)
        if v3_auth_proto and v3_auth_proto.strip().upper() in ("MD5", "SHA", "SHA256"):
            self._v3_auth_proto = v3_auth_proto.strip().upper()
        if v3_priv_proto and v3_priv_proto.strip().upper() == "AES":
            self._v3_priv_proto = "AES"
        if v3_auth_pass is not None:
            self._v3_auth_pass = v3_auth_pass[:128]
        if v3_priv_pass is not None:
            self._v3_priv_pass = v3_priv_pass[:128]

        payload = {
            "version": self._version,
            "community": self._community,
            "v3_username": self._v3_username,
            "v3_sec_level": self._v3_sec_level,
            "v3_auth_proto": self._v3_auth_proto,
            "v3_auth_pass": self._v3_auth_pass,
            "v3_priv_proto": self._v3_priv_proto,
            "v3_priv_pass": self._v3_priv_pass,
        }
        try:
            self._settings_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix=".snmp_", suffix=".tmp", dir=str(self._settings_path.parent))
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, indent=2))
            os.replace(tmp_path, self._settings_path)
        except OSError:
            pass

    def snapshot(self) -> SnmpSwitchState:
        return self.state.model_copy(deep=True)

    async def query(
        self,
        target_ip: str,
        community: Optional[str],
        port_id: str,
        port_number: Optional[int],
        demo_mode: bool,
        version: str = "v2c",
        v3_username: Optional[str] = None,
        v3_sec_level: Optional[str] = None,
        v3_auth_proto: Optional[str] = None,
        v3_auth_pass: Optional[str] = None,
        v3_priv_proto: Optional[str] = None,
        v3_priv_pass: Optional[str] = None,
    ) -> SnmpSwitchState:
        if self.state.running:
            return self.snapshot()

        self._save_settings(
            community,
            version=version,
            v3_username=v3_username,
            v3_sec_level=v3_sec_level,
            v3_auth_proto=v3_auth_proto,
            v3_auth_pass=v3_auth_pass,
            v3_priv_proto=v3_priv_proto,
            v3_priv_pass=v3_priv_pass,
        )
        comm = self._community
        ver = self._version
        u3 = self._v3_username
        sec_lvl = self._v3_sec_level
        a_proto = self._v3_auth_proto
        a_pass = self._v3_auth_pass
        p_proto = self._v3_priv_proto
        p_pass = self._v3_priv_pass

        clean_ip = (target_ip or "").strip()
        self.state = SnmpSwitchState(
            running=True,
            version=ver,
            community="",
            has_community=bool(comm),
            v3_username=u3,
            v3_sec_level=sec_lvl,
            v3_auth_proto=a_proto,
            v3_priv_proto=p_proto,
            has_auth_pass=bool(a_pass),
            has_priv_pass=bool(p_pass),
            target_ip=clean_ip or "—",
        )
        self._on_change()

        def _base_state(**kw: Any) -> SnmpSwitchState:
            return SnmpSwitchState(
                running=False,
                version=ver,
                community="",
                has_community=bool(comm),
                v3_username=u3,
                v3_sec_level=sec_lvl,
                v3_auth_proto=a_proto,
                v3_priv_proto=p_proto,
                has_auth_pass=bool(a_pass),
                has_priv_pass=bool(p_pass),
                target_ip=kw.pop("target_ip", clean_ip or "—"),
                **kw,
            )

        if demo_mode:
            await asyncio.sleep(0.2)
            demo_ip = clean_ip if (clean_ip and clean_ip != "—") else "172.24.10.2"
            demo_port = port_id if (port_id and port_id != "—") else "1/17"
            demo_pnum = port_number if (port_number and 1 <= port_number <= 24) else 17
            demo_aliases = {
                1: "UPLINK-CORE-SW01",
                2: "AP-FL2-NORTH",
                4: "CAM-LOBBY-01",
                6: "PRINTER-FINANCE",
                8: "VOIP-RECEPTION",
                10: "DESKTOP-OPS-04",
                12: "KITCHEN-DISPLAY",
                17: "DESK-W17 • Conf West",
                18: "AP-FL2-SOUTH",
                21: "NVR-RACK-01",
                22: "SERVER-ILO-01",
                23: "UPLINK-IDF3",
                24: "PATCH-SPARE-100M",
                25: "SFP+ CORE-A 10G",
                26: "SFP+ CORE-B 10G",
            }
            demo_ports: List[SnmpPortEntry] = []
            for p in range(1, 25):
                is_up = p in (1, 2, 4, 6, 8, 10, 17, 18, 21, 22, 23, 24) or p == demo_pnum
                is_adm = p in (14, 15)
                spd = 100 if p in (4, 6, 24) else (1000 if is_up else None)
                demo_ports.append(
                    SnmpPortEntry(
                        if_index=p,
                        port_number=p,
                        if_name=f"1/{p}",
                        if_alias=demo_aliases.get(p, "DESK-W17 • Conf West" if p == demo_pnum else ""),
                        oper_up=is_up,
                        admin_down=is_adm,
                        speed_mbps=spd,
                    )
                )
            for sfp in (25, 26):
                demo_ports.append(
                    SnmpPortEntry(
                        if_index=sfp,
                        port_number=sfp,
                        if_name=f"1/{sfp}",
                        if_alias=demo_aliases.get(sfp, ""),
                        oper_up=(sfp == 25),
                        admin_down=False,
                        speed_mbps=10000 if sfp == 25 else None,
                    )
                )
            demo_ifnames = [pe.if_name for pe in demo_ports[:8]] + ["Trk1"]
            ports_up = sum(1 for pe in demo_ports if pe.oper_up)
            self.state = _base_state(
                target_ip=demo_ip,
                last_run_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                sys_name="IDF2-SW03",
                sys_descr=f"ArubaOS-Switch WC.16.11 ({ver.upper()} {'USM ' + sec_lvl if ver == 'v3' else 'community auth'})",
                uptime_str="42d 7h 18m",
                matched_port=demo_port,
                matched_if_name=demo_port,
                matched_if_alias=demo_aliases.get(demo_pnum, "DESK-W17 • Conf West"),
                matched_port_macs=["02:00:00:00:00:10", "F0:9F:C2:00:00:02"],
                if_names=demo_ifnames,
                if_in_errors=0,
                if_out_errors=0,
                poe_budget_w=370.0,
                poe_draw_w=68.4,
                ports_up_count=ports_up,
                ports_total_count=len(demo_ports),
                ports=demo_ports,
                walk_method="SNMPv3 GETBULK" if ver == "v3" else "GETBULK",
                error="",
            )
            self._on_change()
            return self.snapshot()

        if not clean_ip or clean_ip == "—":
            self.state = _base_state(
                target_ip="—",
                last_run_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                error="No Switch Management IP available yet (wait for LLDP/CDP or enter target IP)",
            )
            self._on_change()
            return self.snapshot()

        if ver == "v3" and not u3:
            self.state = _base_state(
                last_run_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                error="SNMPv3 requires a USM Username",
            )
            self._on_change()
            return self.snapshot()

        def _exec_live_snmp() -> SnmpSwitchState:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.8)
            try:
                eng_id = b""
                eng_boots = 0
                eng_time = 0
                if ver == "v3":
                    disc_pkt = encode_snmp_v3_discovery(msg_id=secrets.randbelow(998999) + 1000)
                    sock.sendto(disc_pkt, (clean_ip, 161))
                    disc_raw, disc_peer = sock.recvfrom(4096)
                    if disc_peer and disc_peer[0] != clean_ip:
                        raise ValueError("SNMPv3 discovery response from unexpected peer IP")
                    eng_id, eng_boots, eng_time = decode_snmp_v3_report(disc_raw)
                    if not eng_id:
                        raise ValueError("Switch did not return SNMPv3 authoritativeEngineID")

                def _roundtrip(oids: List[str], pdu_tag: int, max_rep: int = 16) -> Tuple[int, List[Tuple[str, Any]]]:
                    req_id = secrets.randbelow(998999) + 1000
                    if ver == "v3":
                        pkt = encode_snmp_v3_request(
                            username=u3,
                            oids=oids,
                            engine_id=eng_id,
                            engine_boots=eng_boots,
                            engine_time=eng_time,
                            sec_level=sec_lvl,
                            auth_proto=a_proto,
                            auth_pass=a_pass,
                            priv_proto=p_proto,
                            priv_pass=p_pass,
                            req_id=req_id,
                            pdu_tag=pdu_tag,
                            max_repetitions=max_rep,
                        )
                        sock.sendto(pkt, (clean_ip, 161))
                        raw, peer = sock.recvfrom(8192)
                        if peer and peer[0] != clean_ip:
                            raise ValueError("SNMPv3 response from unexpected peer IP")
                        rid, err_s, _ei, pairs, _ptag = decode_snmp_v3_response(
                            raw, sec_level=sec_lvl, auth_proto=a_proto, auth_pass=a_pass, priv_proto=p_proto, priv_pass=p_pass
                        )
                        if rid != req_id:
                            raise ValueError("SNMPv3 response request-id mismatch")
                        return err_s, pairs
                    if pdu_tag == 0xA5:
                        return _snmp_getbulk_roundtrip(sock, clean_ip, comm, oids, non_repeaters=0, max_repetitions=max_rep)
                    return 0, _snmp_udp_roundtrip(sock, clean_ip, comm, oids, pdu_tag)

                def _walk(base_oid: str, max_entries: int = 256, max_rep: int = 24) -> Tuple[Dict[int, Any], str]:
                    if ver == "v2c":
                        return _snmp_walk_table(sock, clean_ip, comm, base_oid, max_entries=max_entries, max_repetitions=max_rep)
                    prefix = base_oid.rstrip(".") + "."
                    out: Dict[int, Any] = {}
                    cur_oid = base_oid
                    fallback = False
                    for _ in range(max_entries):
                        try:
                            err_s, pairs = _roundtrip([cur_oid], 0xA5, max_rep=max_rep)
                            if err_s != 0 or not pairs:
                                fallback = not out
                                break
                        except (ValueError, socket.timeout, OSError):
                            if not out:
                                fallback = True
                            break
                        done = False
                        adv = False
                        for r_oid, r_val in pairs:
                            if r_val is None or not r_oid.startswith(prefix):
                                done = True
                                break
                            try:
                                out[int(r_oid.rsplit(".", 1)[-1])] = r_val
                            except ValueError:
                                pass
                            if r_oid != cur_oid:
                                cur_oid = r_oid
                                adv = True
                            if len(out) >= max_entries:
                                done = True
                                break
                        if done or not adv:
                            break
                    if fallback:
                        cur_oid = base_oid
                        for _ in range(max_entries):
                            _es, nxt = _roundtrip([cur_oid], 0xA1)
                            if not nxt:
                                break
                            r_oid, r_val = nxt[0]
                            if r_val is None or not r_oid.startswith(prefix) or r_oid == cur_oid:
                                break
                            try:
                                out[int(r_oid.rsplit(".", 1)[-1])] = r_val
                            except ValueError:
                                pass
                            cur_oid = r_oid
                        return out, "SNMPv3 GETNEXT"
                    return out, "SNMPv3 GETBULK"

                def _walk_raw(base_oid: str, max_entries: int = 128, max_rep: int = 24) -> Dict[str, Any]:
                    prefix = base_oid.rstrip(".") + "."
                    out: Dict[str, Any] = {}
                    cur_oid = base_oid
                    fallback = False
                    for _ in range(max_entries):
                        try:
                            err_s, pairs = _roundtrip([cur_oid], 0xA5, max_rep=max_rep)
                            if err_s != 0 or not pairs:
                                fallback = not out
                                break
                        except (ValueError, socket.timeout, OSError):
                            if not out:
                                fallback = True
                            break
                        done = False
                        adv = False
                        for r_oid, r_val in pairs:
                            if r_val is None or not r_oid.startswith(prefix):
                                done = True
                                break
                            out[r_oid[len(prefix) :]] = r_val
                            if r_oid != cur_oid:
                                cur_oid = r_oid
                                adv = True
                            if len(out) >= max_entries:
                                done = True
                                break
                        if done or not adv:
                            break
                    if fallback:
                        cur_oid = base_oid
                        for _ in range(max_entries):
                            _es, nxt = _roundtrip([cur_oid], 0xA1)
                            if not nxt:
                                break
                            r_oid, r_val = nxt[0]
                            if r_val is None or not r_oid.startswith(prefix) or r_oid == cur_oid:
                                break
                            out[r_oid[len(prefix) :]] = r_val
                            cur_oid = r_oid
                    return out

                # 1. sysDescr, sysUpTime, sysName
                _es, pairs = _roundtrip(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"], 0xA0)
                vals = {oid: v for oid, v in pairs}
                sys_descr = str(vals.get("1.3.6.1.2.1.1.1.0") or "—")
                uptime_raw = vals.get("1.3.6.1.2.1.1.3.0")
                uptime_str = format_timeticks(uptime_raw if isinstance(uptime_raw, int) else None)
                sys_name = str(vals.get("1.3.6.1.2.1.1.5.0") or "—")

                # 2. Walk ifDescr (1.3.6.1.2.1.2.2.1.2) and always walk ifName (1.3.6.1.2.1.31.1.1.1.1)
                raw_if_map, descr_method = _walk("1.3.6.1.2.1.2.2.1.2")
                if_map: Dict[int, str] = {idx: str(val) for idx, val in raw_if_map.items() if str(val).strip()}

                raw_ifname_map, name_method = _walk("1.3.6.1.2.1.31.1.1.1.1")
                ifname_map: Dict[int, str] = {idx: str(val) for idx, val in raw_ifname_map.items() if str(val).strip()}

                # 2b. Full-switch faceplate tables (non-fatal if switch omits a table)
                alias_map: Dict[int, Any] = {}
                oper_map: Dict[int, Any] = {}
                admin_map: Dict[int, Any] = {}
                highspeed_map: Dict[int, Any] = {}
                speed_map: Dict[int, Any] = {}
                for oid, target_map in (
                    ("1.3.6.1.2.1.31.1.1.1.18", alias_map),
                    ("1.3.6.1.2.1.2.2.1.8", oper_map),
                    ("1.3.6.1.2.1.2.2.1.7", admin_map),
                    ("1.3.6.1.2.1.31.1.1.1.15", highspeed_map),
                ):
                    try:
                        res_m, _ = _walk(oid)
                        target_map.update(res_m)
                    except Exception:
                        pass
                if not highspeed_map:
                    try:
                        res_sp, _ = _walk("1.3.6.1.2.1.2.2.1.5")
                        speed_map.update(res_sp)
                    except Exception:
                        pass

                port_entries = build_snmp_port_entries(
                    if_map, ifname_map, alias_map, oper_map, admin_map, highspeed_map, speed_map
                )
                ports_up_count = sum(1 for pe in port_entries if pe.oper_up)
                ports_total_count = len(port_entries)

                matched_idx, matched_name = _match_if_descr(if_map, port_id, port_number)
                matched_if_name = ifname_map.get(matched_idx, "—") if matched_idx is not None else "—"
                walk_method = descr_method

                name_idx, name_hit = _match_if_descr(ifname_map, port_id, port_number)
                if name_idx is not None:
                    matched_if_name = name_hit
                    if matched_idx is None:
                        matched_idx = name_idx
                        matched_name = name_hit
                        walk_method = name_method

                matched_if_alias = str(alias_map.get(matched_idx, "") or "").strip()[:64] if matched_idx is not None else ""
                if_names_list = [ifname_map[k] for k in sorted(ifname_map.keys())][:64]
                if not if_names_list and if_map:
                    if_names_list = [if_map[k] for k in sorted(if_map.keys())][:64]

                in_err: Optional[int] = None
                out_err: Optional[int] = None
                matched_port_macs: List[str] = []
                if matched_idx is not None:
                    _es2, ep = _roundtrip(
                        [f"1.3.6.1.2.1.2.2.1.14.{matched_idx}", f"1.3.6.1.2.1.2.2.1.20.{matched_idx}"],
                        0xA0,
                    )
                    ev = {o: v for o, v in ep}
                    vi = ev.get(f"1.3.6.1.2.1.2.2.1.14.{matched_idx}")
                    vo = ev.get(f"1.3.6.1.2.1.2.2.1.20.{matched_idx}")
                    if isinstance(vi, int):
                        in_err = vi
                    if isinstance(vo, int):
                        out_err = vo

                    # 2c. Optional BRIDGE-MIB / Q-BRIDGE-MIB learned MACs on matched port
                    try:
                        bp_if_map, _ = _walk("1.3.6.1.2.1.17.1.4.1.2", max_entries=128)
                        if bp_if_map:
                            fdb_map = _walk_raw("1.3.6.1.2.1.17.4.3.1.2", max_entries=192)
                            if not fdb_map:
                                fdb_map = _walk_raw("1.3.6.1.2.1.17.7.1.2.2.1.2", max_entries=192)
                            matched_port_macs = extract_fdb_macs_for_if_index(
                                bp_if_map, fdb_map, matched_idx
                            )
                    except Exception:
                        pass

                # 3. Optional POWER-ETHERNET-MIB
                poe_budget: Optional[float] = None
                poe_draw: Optional[float] = None
                try:
                    _es3, pp = _roundtrip(
                        ["1.3.6.1.2.1.105.1.3.1.1.2.1", "1.3.6.1.2.1.105.1.3.1.1.4.1"],
                        0xA0,
                    )
                    pv = {o: v for o, v in pp}
                    pb = pv.get("1.3.6.1.2.1.105.1.3.1.1.2.1")
                    pd = pv.get("1.3.6.1.2.1.105.1.3.1.1.4.1")
                    if isinstance(pb, int) and pb > 0:
                        poe_budget = float(pb)
                    if isinstance(pd, int) and pd >= 0:
                        poe_draw = float(pd)
                except Exception:
                    pass

                return _base_state(
                    last_run_at=ts,
                    sys_name=sys_name,
                    sys_descr=sys_descr,
                    uptime_str=uptime_str,
                    matched_port=matched_name,
                    matched_if_name=matched_if_name,
                    matched_if_alias=matched_if_alias,
                    matched_port_macs=matched_port_macs,
                    if_names=if_names_list,
                    if_in_errors=in_err,
                    if_out_errors=out_err,
                    poe_budget_w=poe_budget,
                    poe_draw_w=poe_draw,
                    ports_up_count=ports_up_count,
                    ports_total_count=ports_total_count,
                    ports=port_entries,
                    walk_method=walk_method,
                    error="",
                )
            except socket.timeout:
                hint = f"USM '{u3}'/{sec_lvl}" if ver == "v3" else "SNMP community"
                return _base_state(
                    last_run_at=ts,
                    error=f"SNMP{ver} timeout from {clean_ip}:161 (check {hint} / ACL)",
                )
            except Exception as exc:
                return _base_state(
                    last_run_at=ts,
                    error=str(exc)[:80],
                )
            finally:
                sock.close()

        self.state = await asyncio.to_thread(_exec_live_snmp)
        self._on_change()
        return self.snapshot()
