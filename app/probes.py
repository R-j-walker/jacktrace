import ipaddress
import json
import os
import random
import re
import secrets
import socket
import struct
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    L3Connectivity,
    LinkTelemetry,
    PoeTelemetry,
    SfpDomState,
    StressTestResult,
    SwitchNeighbor,
    VlanAndNacTelemetry,
)
from .port_mapper import map_port_to_panel
from .tdr import read_phy_wiring_sync


def _run_cmd(cmd: List[str], timeout: float = 3.0) -> Tuple[int, str]:
    """Run a system CLI command safely and return (returncode, stdout)."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return -1, ""


def _read_sysfs(iface: str, leaf: str, default: str = "") -> str:
    path = f"/sys/class/net/{iface}/{leaf}"
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return default


def _read_sysfs_int(iface: str, leaf: str, default: int = 0) -> int:
    raw = _read_sysfs(iface, leaf, "")
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


_SFP_DOM_CACHE: Dict[str, Tuple[float, SfpDomState]] = {}
_NTP_CACHE: Dict[Tuple[str, str], Tuple[float, Tuple[bool, Optional[float], str]]] = {}


def invalidate_sfp_dom_cache() -> None:
    _SFP_DOM_CACHE.clear()


def parse_ethtool_module_dom(text: str) -> SfpDomState:
    """Parse `ethtool -m <iface>` SFP/SFP+ DOM output into SfpDomState."""
    if not text or "not supported" in text.lower() or "no such device" in text.lower():
        return SfpDomState()

    def _m_str(pat: str) -> str:
        m = re.search(pat, text, re.IGNORECASE | re.MULTILINE)
        return m.group(1).strip() if m else "—"

    def _m_float(pat: str) -> Optional[float]:
        m = re.search(pat, text, re.IGNORECASE | re.MULTILINE)
        if not m:
            return None
        try:
            return round(float(m.group(1)), 2)
        except ValueError:
            return None

    vendor = _m_str(r"^\s*Vendor name\s*:\s*(.+)$")
    part_no = _m_str(r"^\s*Vendor PN\s*:\s*(.+)$")
    serial_no = _m_str(r"^\s*Vendor SN\s*:\s*(.+)$")
    xcvr = _m_str(r"^\s*Transceiver type\s*:\s*(.+)$")
    connector = _m_str(r"^\s*Connector\s*:\s*(.+)$")
    reach = _m_str(r"^\s*Length\s*\((SMF[^)]*|OM[1-4][^)]*|50um[^)]*|62\.5um[^)]*)\)\s*:\s*(.+)$")
    if reach != "—":
        m_len = re.search(r"^\s*Length\s*\(([^)]+)\)\s*:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        reach = f"{m_len.group(1)} {m_len.group(2).strip()}" if m_len else reach
    wl_nm = _m_float(r"^\s*Laser wavelength\s*:\s*([\d.]+)\s*nm")
    temp_c = _m_float(r"^\s*Module temperature\s*:\s*([+-]?[\d.]+)\s*degrees C")
    volt_v = _m_float(r"^\s*Module voltage\s*:\s*([\d.]+)\s*V")
    bias_ma = _m_float(r"^\s*Laser bias current\s*:\s*([\d.]+)\s*mA")
    tx_dbm = _m_float(r"^\s*Laser output power\s*:.*?/\s*([+-]?[\d.]+)\s*dBm")
    rx_dbm = _m_float(r"^\s*Receiver signal average optical power\s*:.*?/\s*([+-]?[\d.]+)\s*dBm")
    tx_hi_al = _m_float(r"^\s*Laser output power high alarm threshold\s*:.*?/\s*([+-]?[\d.]+)\s*dBm")
    tx_lo_al = _m_float(r"^\s*Laser output power low alarm threshold\s*:.*?/\s*([+-]?[\d.]+)\s*dBm")
    rx_hi_al = _m_float(r"^\s*Laser rx power high alarm threshold\s*:.*?/\s*([+-]?[\d.]+)\s*dBm")
    rx_lo_warn = _m_float(r"^\s*Laser rx power low warning threshold\s*:.*?/\s*([+-]?[\d.]+)\s*dBm")
    rx_lo_al = _m_float(r"^\s*Laser rx power low alarm threshold\s*:.*?/\s*([+-]?[\d.]+)\s*dBm")

    has_data = (
        vendor != "—"
        or part_no != "—"
        or tx_dbm is not None
        or rx_dbm is not None
        or temp_c is not None
    )
    if not has_data:
        return SfpDomState()

    eff_rx_warn = rx_lo_warn if rx_lo_warn is not None else -18.0
    eff_rx_alarm = rx_lo_al if rx_lo_al is not None else -24.0
    rx_margin_warn = round(rx_dbm - eff_rx_warn, 2) if rx_dbm is not None else None
    rx_margin_alarm = round(rx_dbm - eff_rx_alarm, 2) if rx_dbm is not None else None
    atten_db = round(tx_dbm - rx_dbm, 2) if (tx_dbm is not None and rx_dbm is not None) else None

    status = "OK"
    if (
        (rx_dbm is not None and (rx_dbm < eff_rx_alarm or (rx_hi_al is not None and rx_dbm > rx_hi_al)))
        or (tx_dbm is not None and ((tx_lo_al is not None and tx_dbm < tx_lo_al) or (tx_hi_al is not None and tx_dbm > tx_hi_al)))
        or (temp_c is not None and temp_c > 75.0)
    ):
        status = "ALARM"
    elif (rx_dbm is not None and rx_dbm < eff_rx_warn) or (temp_c is not None and temp_c > 65.0):
        status = "WARN"

    return SfpDomState(
        supported=True,
        present=True,
        vendor=vendor,
        part_number=part_no,
        serial_number=serial_no,
        transceiver_type=xcvr,
        connector_type=connector,
        reach_summary=reach,
        wavelength_nm=wl_nm,
        temp_c=temp_c,
        voltage_v=volt_v,
        bias_ma=bias_ma,
        tx_power_dbm=tx_dbm,
        rx_power_dbm=rx_dbm,
        tx_high_alarm_dbm=tx_hi_al,
        tx_low_alarm_dbm=tx_lo_al,
        rx_high_alarm_dbm=rx_hi_al,
        rx_low_warn_dbm=rx_lo_warn,
        rx_low_alarm_dbm=rx_lo_al,
        rx_margin_warn_db=rx_margin_warn,
        rx_margin_alarm_db=rx_margin_alarm,
        attenuation_db=atten_db,
        status=status,
    )


def read_sfp_dom(iface: str, force: bool = False) -> SfpDomState:
    """Read SFP/SFP+ DOM optics telemetry (10s positive cache, 120s negative copper-NIC cache)."""
    if os.name == "nt" or not iface:
        return SfpDomState()
    now_m = time.monotonic()
    cached = _SFP_DOM_CACHE.get(iface)
    if not force and cached:
        ttl = 10.0 if cached[1].present else 120.0
        if (now_m - cached[0]) < ttl:
            return cached[1].model_copy(deep=True)

    rc, out = _run_cmd(["ethtool", "-m", iface], timeout=2.0)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if rc != 0 and not out and not is_root:
        rc, out = _run_cmd(["sudo", "-n", "ethtool", "-m", iface], timeout=2.0)
    dom = parse_ethtool_module_dom(out) if rc == 0 else SfpDomState()
    _SFP_DOM_CACHE[iface] = (now_m, dom)
    return dom.model_copy(deep=True)


def _parse_ethtool_modes(block: str) -> List[str]:
    """Parse ethtool advertised link modes block into sorted human-readable labels."""
    if not block:
        return []
    seen: set[Tuple[int, int]] = set()
    parsed_items: List[Tuple[int, int, str]] = []
    for spd_str, dup_raw in re.findall(r"\b(\d+)base[A-Za-z0-9_-]*/(Half|Full)\b", block, re.IGNORECASE):
        spd = int(spd_str)
        is_full = 1 if dup_raw.lower() == "full" else 0
        key = (spd, is_full)
        if key in seen:
            continue
        seen.add(key)
        spd_lbl = f"{spd / 1000:g}G" if spd >= 1000 else f"{spd}M"
        dup_lbl = "FD" if is_full else "HD"
        parsed_items.append((spd, is_full, f"{spd_lbl}/{dup_lbl}"))
    parsed_items.sort(key=lambda t: (t[0], t[1]))
    return [t[2] for t in parsed_items]


def parse_ethtool_output(text: str) -> dict:
    """Parse standard `ethtool <iface>` output including link partner capabilities."""
    speed_mbps: Optional[int] = None
    duplex = "Unknown"
    autoneg = True
    link_detected: Optional[bool] = None

    m_spd = re.search(r"Speed:\s*(\d+)\s*Mb/s", text)
    if m_spd:
        speed_mbps = int(m_spd.group(1))

    m_dup = re.search(r"Duplex:\s*(\w+)", text)
    if m_dup:
        duplex = m_dup.group(1)

    m_an = re.search(r"^\s*Auto-negotiation:\s*(\w+)", text, re.IGNORECASE | re.MULTILINE)
    if m_an:
        autoneg = m_an.group(1).lower() == "on"

    m_lnk = re.search(r"Link detected:\s*(yes|no)", text, re.IGNORECASE)
    if m_lnk:
        link_detected = m_lnk.group(1).lower() == "yes"

    m_ms = re.search(r"master-slave status:\s*(\w+)", text, re.IGNORECASE)
    master_slave = "Unknown"
    if m_ms:
        ms_raw = m_ms.group(1).lower()
        if ms_raw == "master":
            master_slave = "Master"
        elif ms_raw == "slave":
            master_slave = "Slave"

    m_mdix = re.search(r"MDI-X:\s*(\S+)", text, re.IGNORECASE)
    mdix_state = "Unknown"
    if m_mdix:
        mx_raw = m_mdix.group(1).lower()
        if mx_raw.startswith("on"):
            mdix_state = "MDI-X"
        elif mx_raw.startswith("off"):
            mdix_state = "MDI"

    # Extract multi-line capability sections
    partner_block = ""
    m_part = re.search(
        r"Link partner advertised link modes:(.*?)(?:\n\t[A-Z]|\Z)",
        text,
        re.DOTALL,
    )
    if m_part:
        partner_block = m_part.group(1)

    local_block = ""
    m_loc = re.search(
        r"Advertised link modes:(.*?)(?:\n\t[A-Z]|\Z)",
        text,
        re.DOTALL,
    )
    if m_loc:
        local_block = m_loc.group(1)

    multi_modes = ("1000baseT", "2500baseT", "5000baseT", "10000baseT")
    partner_1g = any(m in partner_block for m in multi_modes)
    partner_modes = _parse_ethtool_modes(partner_block)
    local_1g = any(m in local_block for m in multi_modes) if local_block else True

    return {
        "speed_mbps": speed_mbps,
        "duplex": duplex,
        "autoneg": autoneg,
        "link_detected": link_detected,
        "partner_supports_1g": partner_1g,
        "partner_advertised_modes": partner_modes,
        "local_supports_1g": local_1g,
        "mdix_state": mdix_state,
        "master_slave": master_slave,
    }


def read_link_telemetry(iface: str) -> LinkTelemetry:
    operstate = _read_sysfs(iface, "operstate", "down")
    carrier_str = _read_sysfs(iface, "carrier", "0")
    mac = _read_sysfs(iface, "address", "00:00:00:00:00:00").upper()
    rx_crc = _read_sysfs_int(iface, "statistics/rx_crc_errors", 0)
    rx_pkts = _read_sysfs_int(iface, "statistics/rx_packets", 0)
    tx_pkts = _read_sysfs_int(iface, "statistics/tx_packets", 0)

    rc, eth_out = _run_cmd(["ethtool", iface], timeout=2.0)
    if rc != 0:
        rc, eth_out = _run_cmd(["sudo", "-n", "ethtool", iface], timeout=2.0)

    parsed = parse_ethtool_output(eth_out) if eth_out else {}
    carrier_up = (carrier_str == "1") or bool(parsed.get("link_detected"))

    speed = parsed.get("speed_mbps")
    if speed is None and carrier_up:
        spd_sys = _read_sysfs(iface, "speed", "")
        if spd_sys.isdigit():
            speed = int(spd_sys)

    duplex = parsed.get("duplex", "Unknown")
    if duplex == "Unknown" and carrier_up:
        dup_sys = _read_sysfs(iface, "duplex", "")
        if dup_sys:
            duplex = dup_sys.capitalize()

    partner_1g = parsed.get("partner_supports_1g", False)
    local_1g = parsed.get("local_supports_1g", True)

    downshift = False
    if not carrier_up:
        note = "No link carrier — plug into wall socket or tap PULSE HARDWARE TDR"
    elif speed and speed >= 2500:
        note = f"All 4 TIA-568B pairs active ({speed / 1000:.1f}GBASE-T multi-gig verified)"
    elif speed and speed >= 1000:
        note = "All 4 TIA-568B pairs active (1000BASE-T verified)"
    elif speed == 100 and partner_1g and local_1g:
        downshift = True
        note = "FAULT SUSPECTED: Switch advertises 1GbE but link downshifted to 100M (Pair C 4-5 or Pair D 7-8 open!)"
    elif speed == 100:
        note = "2-Pair 100BASE-TX link (Switch port only advertises 100M)"
    elif speed == 10:
        downshift = partner_1g
        note = "10BASE-T link — check cable quality or switch speed setting"
    else:
        note = "Carrier active"

    phy_wiring = read_phy_wiring_sync(
        iface,
        carrier_up=carrier_up,
        speed_mbps=speed if carrier_up else None,
        ethtool_mdix=parsed.get("mdix_state", "Unknown"),
        ethtool_ms=parsed.get("master_slave", "Unknown"),
    )
    sfp_dom = read_sfp_dom(iface) if carrier_up else SfpDomState()

    return LinkTelemetry(
        iface=iface,
        carrier_up=carrier_up,
        operstate=operstate,
        mac_address=mac,
        speed_mbps=speed if carrier_up else None,
        duplex=duplex if carrier_up else "Down",
        autoneg=parsed.get("autoneg", True),
        partner_supports_1g=partner_1g,
        partner_advertised_modes=parsed.get("partner_advertised_modes", []) if carrier_up else [],
        local_supports_1g=local_1g,
        pair_downshift_suspected=downshift,
        pair_diagnostic_note=note,
        rx_crc_errors=rx_crc,
        rx_packets=rx_pkts,
        tx_packets=tx_pkts,
        phy_wiring=phy_wiring,
        sfp_dom=sfp_dom,
    )


def _as_list(val: Any) -> List[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def clean_switch_model_and_vendor(descr: str, fallback_model: str = "") -> Tuple[str, str]:
    """Extract a concise human-readable switch make/model from verbose LLDP/CDP descriptions."""
    raw = f"{fallback_model} {descr}".strip()
    if not raw:
        return "Managed Network Switch", "Unknown"

    low = raw.lower()
    if "cisco" in low:
        vendor = "Cisco Systems"
        # Look for Catalyst / Nexus / CBS / Meraki model numbers
        m = re.search(r"(WS-C[0-9A-Z-]+|C9[2345]00[0-9A-Z-]*|C2960[A-Z0-9-]*|C3[678]50[A-Z0-9-]*|SG[0-9A-Z-]+|CBS[0-9A-Z-]+|MS[1234][0-9]{2}[A-Z0-9-]*)", raw, re.I)
        if m:
            mdl = m.group(1).upper().replace("WS-C", "Catalyst ")
            if not mdl.startswith(("Cisco", "Catalyst", "Meraki")):
                mdl = f"Cisco {mdl}"
            elif mdl.startswith("Catalyst"):
                mdl = f"Cisco {mdl}"
            return mdl, vendor
        return "Cisco Switch", vendor

    if "ubiquiti" in low or "unifi" in low or "usw-" in low or "edgeswitch" in low:
        vendor = "Ubiquiti Inc."
        m = re.search(r"(USW-[A-Za-z0-9-]+|US-[0-9A-Za-z-]+|ES-[0-9A-Za-z-]+)", raw)
        return (f"Ubiquiti {m.group(1)}" if m else "Ubiquiti UniFi Switch"), vendor

    if "aruba" in low or "procurve" in low or "hewlett" in low or bool(re.search(r"\bjl\d{3}", low)):
        vendor = "HPE / Aruba"
        m = re.search(r"(Aruba\s+[0-9A-Za-z-]+|JL[0-9]{3}[A-Z]?|J9[0-9]{3}[A-Z]?)", raw, re.I)
        return (m.group(1) if m else "HPE Aruba Switch"), vendor

    if "juniper" in low or "junos" in low or "ex2" in low or "ex3" in low or "ex4" in low:
        vendor = "Juniper Networks"
        m = re.search(r"(EX[0-9]{4}[A-Za-z0-9-]*|QFX[0-9]{4}[A-Za-z0-9-]*)", raw, re.I)
        return (f"Juniper {m.group(1).upper()}" if m else "Juniper JUNOS Switch"), vendor

    if "mikrotik" in low or "routeros" in low or "swos" in low:
        vendor = "MikroTik"
        m = re.search(r"(CRS[0-9A-Za-z-]+|CSS[0-9A-Za-z-]+|RB[0-9A-Za-z-]+)", raw)
        return (f"MikroTik {m.group(1)}" if m else "MikroTik Switch"), vendor

    if "netgear" in low:
        vendor = "Netgear"
        m = re.search(r"(GS[0-9]{3}[A-Za-z0-9-]*|MS[0-9]{3}[A-Za-z0-9-]*|M4[0-9]{3}[A-Za-z0-9-]*)", raw, re.I)
        return (f"Netgear {m.group(1).upper()}" if m else "Netgear Managed Switch"), vendor

    if "fortinet" in low or "fortiswitch" in low:
        return "Fortinet FortiSwitch", "Fortinet"

    if "grandstream" in low or "gwn7" in low:
        vendor = "Grandstream Networks"
        m = re.search(r"(GWN[0-9A-Z-]+)", raw, re.I)
        return (f"Grandstream {m.group(1).upper()}" if m else "Grandstream Switch"), vendor

    # Generic first line trimmed
    first_line = descr.splitlines()[0].strip() if descr else fallback_model
    return (first_line[:44] if first_line else "Managed Switch"), "Generic"


def _extract_lldp_chassis(ent: dict) -> Tuple[str, dict]:
    """Extract (chassis_name, chassis_body) from an lldpcli neighbor entry."""
    chassis = ent.get("chassis", {})
    if not isinstance(chassis, dict):
        return "", {}
    if "id" in chassis or "descr" in chassis:
        return str(chassis.get("name", "")), chassis
    if len(chassis) >= 1:
        c_name = next(iter(chassis.keys()))
        c_body = chassis[c_name] if isinstance(chassis[c_name], dict) else {}
        return c_name, c_body
    return "", {}


def _score_lldp_neighbor(ent: dict) -> int:
    """Rank an LLDP/CDP neighbor entry so switches/bridges beat peer endpoints."""
    _c_name, c_body = _extract_lldp_chassis(ent)
    score = 0
    bridge_on = False
    for cap in _as_list(c_body.get("capability")):
        if not isinstance(cap, dict):
            continue
        ctype = str(cap.get("type", "")).lower()
        enabled = cap.get("enabled") is True or str(cap.get("enabled", "")).lower() in ("yes", "true", "1")
        if ctype == "bridge" and enabled:
            score += 100
            bridge_on = True
        elif ctype == "router" and enabled:
            score += 40

    med = ent.get("lldp-med", {})
    if isinstance(med, dict):
        dtype = str(med.get("device-type", "")).lower()
        if "network connectivity" in dtype or "switch" in dtype:
            score += 40

    port = ent.get("port", {})
    if isinstance(port, dict):
        pid = port.get("id", {})
        if isinstance(pid, dict) and pid.get("type") and str(pid.get("type", "")).lower() != "mac":
            score += 30
        if port.get("power"):
            score += 20

    if "CDP" in str(ent.get("via", "")).upper() or ent.get("vlan"):
        score += 20

    descr_low = str(c_body.get("descr", "")).lower()
    if not bridge_on and any(tok in descr_low for tok in ("debian", "ubuntu", "linux", "windows", "darwin", "raspbian")):
        score -= 60
    return score


def parse_lldpcli_json(
    raw_json: str, iface: str
) -> Tuple[SwitchNeighbor, PoeTelemetry, Optional[int], str, Optional[int]]:
    """
    Parse `lldpcli -f json show neighbors details` output for `iface`.
    Normalizes single-neighbor dicts and multi-neighbor lists (e.g. LLDP + CDPv2).
    Returns: (SwitchNeighbor, PoeTelemetry, native_vlan, native_vlan_name, voice_vlan)
    """
    try:
        data = json.loads(raw_json) if raw_json else {}
    except (json.JSONDecodeError, TypeError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    lldp_root = data.get("lldp", {})
    raw_ifaces = _as_list(lldp_root.get("interface"))

    entries: List[dict] = []
    for item in raw_ifaces:
        if isinstance(item, dict):
            if iface in item:
                entries.extend(_as_list(item[iface]))
            elif item.get("name") == iface:
                entries.append(item)
            elif not entries and len(item) == 1:
                # Fallback if only one interface exists
                only_key = next(iter(item.keys()))
                if only_key == iface:
                    entries.extend(_as_list(item[only_key]))

    if not entries:
        return SwitchNeighbor(), PoeTelemetry(), None, "Untagged / Unknown", None

    # Group multi-protocol records belonging to the same neighbor (e.g. LLDP + CDPv2)
    # and select the highest-scoring neighbor so peer Linux/station hosts never overwrite
    # the upstream switch's description or identity.
    name_to_mac: Dict[str, str] = {}
    for ent in entries:
        c_name, c_body = _extract_lldp_chassis(ent)
        cid = c_body.get("id", {})
        if c_name and isinstance(cid, dict) and cid.get("type") == "mac" and cid.get("value"):
            name_to_mac.setdefault(c_name.strip().lower(), str(cid["value"]).upper())

    groups: Dict[str, List[dict]] = {}
    for idx, ent in enumerate(entries):
        c_name, c_body = _extract_lldp_chassis(ent)
        cname_low = c_name.strip().lower()
        cid = c_body.get("id", {})
        if isinstance(cid, dict) and cid.get("type") == "mac" and cid.get("value"):
            nkey = f"mac:{str(cid['value']).upper()}"
        elif cname_low and cname_low in name_to_mac:
            nkey = f"mac:{name_to_mac[cname_low]}"
        elif cname_low:
            nkey = f"name:{cname_low}"
        else:
            nkey = f"idx:{idx}"
        groups.setdefault(nkey, []).append(ent)

    best_key = max(groups.keys(), key=lambda k: max(_score_lldp_neighbor(e) for e in groups[k]))
    selected_entries = groups[best_key]

    protocols: List[str] = []
    sw_name = ""
    raw_descr = ""
    inv_mfg = ""
    inv_model = ""
    mgmt_ip = ""
    chassis_mac = ""
    port_id = ""
    port_descr = ""
    native_vlan: Optional[int] = None
    native_vlan_name = "Untagged / Unknown"
    voice_vlan: Optional[int] = None
    poe = PoeTelemetry()

    for ent in selected_entries:
        via = str(ent.get("via", "LLDP")).upper()
        proto_clean = "CDP" if "CDP" in via else via
        if proto_clean not in protocols:
            protocols.append(proto_clean)

        # Chassis block: either {"SW-01": {...}} or direct {"descr": ..., "id": ...}
        c_name, c_body = _extract_lldp_chassis(ent)
        if c_body or c_name:
            if c_name and not sw_name:
                sw_name = c_name
            descr_val = str(c_body.get("descr", ""))
            if len(descr_val) > len(raw_descr):
                raw_descr = descr_val

            cid = c_body.get("id", {})
            if isinstance(cid, dict) and cid.get("type") == "mac" and not chassis_mac:
                chassis_mac = str(cid.get("value", "")).upper()

            mips = _as_list(c_body.get("mgmt-ip"))
            for ip_item in mips:
                ip_s = str(ip_item.get("value") if isinstance(ip_item, dict) else ip_item)
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip_s) and not mgmt_ip:
                    mgmt_ip = ip_s

        # Port block
        port = ent.get("port", {})
        if isinstance(port, dict):
            pid = port.get("id", {})
            pid_val = str(pid.get("value", "")) if isinstance(pid, dict) else str(pid)
            pdesc_val = str(port.get("descr", ""))
            # Prefer short interface IDs like Gi1/0/24 over MAC addresses
            if pid_val and (not port_id or ":" in port_id):
                port_id = pid_val
            if pdesc_val and not port_descr:
                port_descr = pdesc_val

            # 802.3 Power via MDI TLV inside port.power
            pwr = port.get("power", {})
            if isinstance(pwr, dict) and pwr:
                supp = str(pwr.get("supported", "")).lower() in ("yes", "true", "1")
                enab = str(pwr.get("enabled", "")).lower() in ("yes", "true", "1")
                p_cls = str(pwr.get("class", "—"))
                p_typ = str(pwr.get("type", pwr.get("device-type", "")))
                p_pairs = str(pwr.get("powerpairs", pwr.get("pairs", "signal")))
                alloc_raw = pwr.get("allocated", pwr.get("power-allocated"))
                req_raw = pwr.get("requested", pwr.get("power-requested"))

                def _to_watts(v: Any) -> Optional[float]:
                    if v is None:
                        return None
                    m_num = re.search(r"(\d+(?:\.\d+)?)", str(v))
                    if not m_num:
                        return None
                    val_f = float(m_num.group(1))
                    # lldpd reports milliwatts if > 100 (e.g. 25500 -> 25.5W)
                    return round(val_f / 1000.0, 1) if val_f > 100 else round(val_f, 1)

                alloc_w = _to_watts(alloc_raw)
                req_w = _to_watts(req_raw)
                p_cls_low = p_cls.lower()
                cls_num_m = re.search(r"(\d+)", p_cls_low)
                cls_num = int(cls_num_m.group(1)) if cls_num_m else None
                is_type4 = "4" in p_typ or (cls_num in (7, 8)) or (alloc_w is not None and alloc_w > 60.0)
                is_type3 = "3" in p_typ or (cls_num in (5, 6)) or (alloc_w is not None and alloc_w > 30.0)
                is_at = "2" in p_typ or cls_num == 4 or (alloc_w is not None and alloc_w > 15.5)
                if is_type4:
                    std_lbl = "802.3bt PoE++ (Type 4)"
                    poe_type_lbl = "Type 4 (4-pair)"
                    four_pair = True
                elif is_type3:
                    std_lbl = "802.3bt PoE++ (Type 3)"
                    poe_type_lbl = "Type 3 (4-pair)"
                    four_pair = True
                elif is_at:
                    std_lbl = "802.3at PoE+"
                    poe_type_lbl = "Type 2 (2-pair)"
                    four_pair = False
                elif supp or enab:
                    std_lbl = "802.3af PoE"
                    poe_type_lbl = "Type 1 (2-pair)"
                    four_pair = False
                else:
                    std_lbl = "None"
                    poe_type_lbl = "—"
                    four_pair = False
                if supp or enab or alloc_w:
                    poe = PoeTelemetry(
                        supported=supp or enab,
                        enabled=enab or bool(alloc_w),
                        standard=std_lbl,
                        poe_type=poe_type_lbl,
                        power_class=p_cls,
                        allocated_watts=alloc_w,
                        requested_watts=req_w,
                        four_pair=four_pair,
                        power_pairs="4-pair (Alt A+B)" if four_pair else p_pairs,
                        source_protocol=f"{proto_clean} MDI-Power TLV",
                    )

        # VLANs block
        for vl in _as_list(ent.get("vlan")):
            if isinstance(vl, dict):
                vid_s = str(vl.get("vlan-id", ""))
                vname = str(vl.get("value", ""))
                is_pvid = str(vl.get("pvid", "")).lower() in ("yes", "true", "1")
                if vid_s.isdigit():
                    vid_i = int(vid_s)
                    if is_pvid or native_vlan is None:
                        native_vlan = vid_i
                        if vname:
                            native_vlan_name = f"VLAN {vid_i} ({vname})"
                        else:
                            native_vlan_name = f"VLAN {vid_i}"
                    elif "voice" in vname.lower() or "voip" in vname.lower():
                        voice_vlan = vid_i

        # LLDP-MED Voice Policy & Inventory block
        med = ent.get("lldp-med", {})
        if isinstance(med, dict):
            inv = med.get("inventory", {})
            if isinstance(inv, dict):
                if not inv_mfg and inv.get("manufacturer"):
                    inv_mfg = str(inv.get("manufacturer", "")).strip()
                if not inv_model and inv.get("model"):
                    inv_model = str(inv.get("model", "")).strip()
            for pol in _as_list(med.get("policy")):
                if isinstance(pol, dict):
                    app_t = str(pol.get("apptype", pol.get("application_type", ""))).lower()
                    vid_m = str(pol.get("vid", pol.get("vlan-id", "")))
                    if "voice" in app_t and vid_m.isdigit():
                        voice_vlan = int(vid_m)

    model, vendor = clean_switch_model_and_vendor(raw_descr)
    if vendor == "Generic" and (inv_mfg or inv_model):
        model, vendor = clean_switch_model_and_vendor(
            f"{inv_mfg} {inv_model}".strip(),
            fallback_model=inv_model or raw_descr,
        )
    panel = map_port_to_panel(port_id, port_descr, model, raw_descr)
    conf = "HIGH" if len(protocols) >= 2 else "CONFIRMED"

    neighbor = SwitchNeighbor(
        detected=True,
        protocols=protocols,
        confidence=conf,
        switch_name=sw_name or "Unnamed Switch",
        model=model,
        vendor=vendor,
        raw_descr=raw_descr,
        mgmt_ip=mgmt_ip or "—",
        chassis_mac=chassis_mac or "—",
        port_id=port_id or port_descr or "—",
        port_descr=port_descr or "—",
        panel=panel,
    )
    return neighbor, poe, native_vlan, native_vlan_name, voice_vlan


def extract_lldp_tagged_vlans(raw_json: str, iface: str) -> List[int]:
    """Extract non-PVID 802.1Q VLAN IDs advertised by LLDP neighbor TLVs."""
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    entries = _as_list(data.get("lldp", {}).get("interface"))
    tagged: List[int] = []
    for item in entries:
        if not isinstance(item, dict) or iface not in item:
            continue
        ent = item[iface]
        for vl in _as_list(ent.get("vlan")):
            if not isinstance(vl, dict):
                continue
            vid_s = str(vl.get("vlan-id", ""))
            is_pvid = str(vl.get("pvid", "")).lower() in ("yes", "true", "1")
            if vid_s.isdigit() and not is_pvid:
                vid_i = int(vid_s)
                if 1 <= vid_i <= 4094 and vid_i not in tagged:
                    tagged.append(vid_i)
    return sorted(tagged)


def query_switch_and_vlans(
    iface: str, sniffer_data: dict
) -> Tuple[SwitchNeighbor, PoeTelemetry, VlanAndNacTelemetry]:
    rc, out = _run_cmd(["lldpcli", "-f", "json", "show", "neighbors", "details"], timeout=2.5)
    if rc != 0:
        rc, out = _run_cmd(["sudo", "-n", "lldpcli", "-f", "json", "show", "neighbors", "details"], timeout=2.5)

    neighbor, poe, native_vlan, native_vlan_name, voice_vlan = (
        parse_lldpcli_json(out, iface) if (rc == 0 and out) else (SwitchNeighbor(), PoeTelemetry(), None, "Untagged / Unknown", None)
    )
    lldp_tagged = extract_lldp_tagged_vlans(out, iface) if (rc == 0 and out) else []

    # Supplement or fallback using direct AF_PACKET sniffer cache
    raw_nb = sniffer_data.get("raw_neighbor", {})
    if not neighbor.detected and raw_nb:
        proto = raw_nb.get("protocol", "LLDP")
        raw_descr = raw_nb.get("raw_descr", "")
        raw_mdl = raw_nb.get("model", "")
        mdl, vnd = clean_switch_model_and_vendor(raw_descr, raw_mdl)
        pid = raw_nb.get("port_id", "—")
        pdesc = raw_nb.get("port_descr", "—")
        neighbor = SwitchNeighbor(
            detected=True,
            protocols=[proto],
            confidence="CONFIRMED",
            switch_name=raw_nb.get("switch_name", "Switch"),
            model=mdl,
            vendor=vnd,
            raw_descr=raw_descr,
            mgmt_ip=raw_nb.get("mgmt_ip", "—"),
            chassis_mac=raw_nb.get("chassis_mac", "—"),
            port_id=pid,
            port_descr=pdesc,
            panel=map_port_to_panel(pid, pdesc, mdl, raw_descr),
        )

    raw_poe = raw_nb.get("poe") if isinstance(raw_nb, dict) else None
    if isinstance(raw_poe, dict) and raw_poe.get("enabled"):
        raw_alloc = raw_poe.get("allocated_watts") or 0.0
        cur_alloc = poe.allocated_watts or 0.0
        if (not poe.enabled) or raw_poe.get("four_pair") and not poe.four_pair or raw_alloc > cur_alloc:
            poe = PoeTelemetry(
                supported=bool(raw_poe.get("supported", True)),
                enabled=bool(raw_poe.get("enabled", True)),
                standard=str(raw_poe.get("standard") or poe.standard),
                poe_type=str(raw_poe.get("poe_type") or poe.poe_type),
                power_class=str(raw_poe.get("power_class") or poe.power_class),
                allocated_watts=raw_poe.get("allocated_watts") if raw_poe.get("allocated_watts") is not None else poe.allocated_watts,
                requested_watts=raw_poe.get("requested_watts") if raw_poe.get("requested_watts") is not None else poe.requested_watts,
                pse_max_watts=raw_poe.get("pse_max_watts") if raw_poe.get("pse_max_watts") is not None else poe.pse_max_watts,
                four_pair=bool(raw_poe.get("four_pair", poe.four_pair)),
                power_pairs=str(raw_poe.get("power_pairs") or poe.power_pairs),
                source_protocol=str(raw_poe.get("source_protocol") or poe.source_protocol),
            )

    if native_vlan is None and str(raw_nb.get("native_vlan", "")).isdigit():
        native_vlan = int(raw_nb["native_vlan"])
        native_vlan_name = f"VLAN {native_vlan}"
    if voice_vlan is None and str(raw_nb.get("voice_vlan", "")).isdigit():
        voice_vlan = int(raw_nb["voice_vlan"])

    tagged = sorted(set(sniffer_data.get("tagged_vlans", [])) | set(lldp_tagged))
    if native_vlan and native_vlan not in tagged and voice_vlan:
        tagged = sorted(set(tagged + [native_vlan, voice_vlan]))

    eapol_seen = bool(sniffer_data.get("eapol_seen", False))
    nac_status = "802.1X Required (EAPOL Challenge Seen!)" if eapol_seen else "Open (No EAPOL Challenge)"

    vlan_info = VlanAndNacTelemetry(
        native_vlan=native_vlan,
        native_vlan_name=native_vlan_name,
        voice_vlan=voice_vlan,
        tagged_vlans=tagged,
        eapol_8021x_seen=eapol_seen,
        nac_status=nac_status,
    )
    return neighbor, poe, vlan_info


def _ping_single_ms(target_ip: str, iface: str = "") -> Optional[float]:
    if not target_ip or target_ip == "—":
        return None
    cmd = ["ping", "-c", "1", "-W", "1"]
    if iface and os.name != "nt":
        cmd.extend(["-I", iface])
    cmd.extend(["--", target_ip])
    rc, out = _run_cmd(cmd, timeout=2.0)
    if rc != 0:
        return None
    m = re.search(r"time[=<]([\d.]+)\s*ms", out)
    return round(float(m.group(1)), 2) if m else None


def _build_dns_a_query(hostname: str, txid: int) -> bytes:
    """Construct a standard UDP DNS A-record query packet."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in hostname.strip(".").split("."):
        enc = label.encode("ascii", errors="ignore")[:63]
        if enc:
            qname.append(len(enc))
            qname.extend(enc)
    qname.append(0)
    return header + bytes(qname) + struct.pack("!HH", 1, 1)


def _skip_dns_name(data: bytes, offset: int) -> int:
    n = len(data)
    while offset < n:
        ln = data[offset]
        if ln == 0:
            return offset + 1
        if (ln & 0xC0) == 0xC0:
            return min(n, offset + 2)
        offset += 1 + ln
    return n


def _parse_dns_a_response(data: bytes, expected_txid: int) -> Optional[str]:
    """Extract the first IPv4 A-record address from a DNS UDP response."""
    if len(data) < 12:
        return None
    txid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if txid != (expected_txid & 0xFFFF):
        return None
    if not (flags & 0x8000) or (flags & 0x000F) != 0 or ancount < 1:
        return None

    off = 12
    for _ in range(qdcount):
        off = _skip_dns_name(data, off)
        off += 4
        if off > len(data):
            return None

    for _ in range(ancount):
        off = _skip_dns_name(data, off)
        if off + 10 > len(data):
            return None
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[off : off + 10])
        off += 10
        if off + rdlength > len(data):
            return None
        if rtype == 1 and rclass == 1 and rdlength == 4:
            return socket.inet_ntoa(data[off : off + 4])
        off += rdlength
    return None


def _bind_sock_to_iface(sock: socket.socket, iface: str) -> bool:
    """Bind socket to `iface` via SO_BINDTODEVICE on Linux. Returns False if permission denied."""
    if iface and os.name != "nt" and hasattr(socket, "SO_BINDTODEVICE"):
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_BINDTODEVICE,
                iface.encode("utf-8") + b"\x00",
            )
        except PermissionError:
            return False
    return True


def _detect_iface_dns(iface: str) -> str:
    """Resolve an interface-scoped routable IPv4 DNS server, skipping loopback resolvers (e.g. 127.0.0.53)."""
    if os.name != "nt" and iface:
        rc, nm_out = _run_cmd(["nmcli", "-t", "-f", "IP4.DNS", "dev", "show", iface], timeout=1.5)
        if rc == 0 and nm_out:
            for line in nm_out.splitlines():
                if ":" in line:
                    cand = line.split(":", 1)[1].strip()
                else:
                    cand = line.strip()
                try:
                    ip_obj = ipaddress.ip_address(cand)
                    if ip_obj.version == 4 and not ip_obj.is_loopback and not ip_obj.is_unspecified:
                        return str(ip_obj)
                except ValueError:
                    continue

    if os.path.exists("/etc/resolv.conf"):
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            try:
                                ip_obj = ipaddress.ip_address(parts[1].strip())
                                if not ip_obj.is_loopback and not ip_obj.is_unspecified:
                                    return str(ip_obj)
                            except ValueError:
                                continue
        except OSError:
            pass
    return "—"


def _resolve_dns_via_iface(
    hostname: str,
    dns_server: str,
    iface: str,
    timeout: float = 1.5,
) -> Tuple[Optional[float], Optional[str]]:
    """Resolve `hostname` over UDP/53 bound explicitly to `iface`, with 1.1.1.1 fallback."""
    candidates: List[str] = []
    try:
        addr_obj = ipaddress.ip_address((dns_server or "").strip())
        if addr_obj.version == 4 and not addr_obj.is_loopback and not addr_obj.is_unspecified:
            candidates.append(str(addr_obj))
    except ValueError:
        pass
    if "1.1.1.1" not in candidates:
        candidates.append("1.1.1.1")

    for idx, target_dns in enumerate(candidates):
        per_timeout = timeout if idx == 0 else min(1.0, timeout)
        txid = secrets.randbelow(65534) + 1
        pkt = _build_dns_a_query(hostname, txid)
        t0 = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(per_timeout)
                if not _bind_sock_to_iface(sock, iface):
                    # Non-root Linux fallback without SO_BINDTODEVICE
                    socket.getaddrinfo(hostname, 80, socket.AF_INET)
                    return round((time.perf_counter() - t0) * 1000.0, 1), None
                sock.sendto(pkt, (target_dns, 53))
                resp, peer = sock.recvfrom(1024)
                if peer and peer[0] != target_dns:
                    continue
                ip_ans = _parse_dns_a_response(resp, txid)
                if ip_ans:
                    return round((time.perf_counter() - t0) * 1000.0, 1), ip_ans
        except OSError:
            continue
    return None, None


def _probe_http_204_via_iface(
    iface: str,
    dns_server: str,
    resolved_ip: Optional[str] = None,
    timeout: float = 1.8,
) -> Tuple[bool, Optional[float], bool]:
    """Run HTTP 204 connectivity/captive-portal check bound explicitly to `iface`."""
    host = "connectivitycheck.gstatic.com"
    target_ip = resolved_ip
    if not target_ip:
        _, target_ip = _resolve_dns_via_iface(host, dns_server, iface, timeout=min(1.2, timeout))
    if not target_ip:
        return False, None, False

    t1 = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if not _bind_sock_to_iface(sock, iface):
                req = urllib.request.Request(
                    f"http://{host}/generate_204",
                    headers={"User-Agent": "JackTrace/2.0"},
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    ms = round((time.perf_counter() - t1) * 1000.0, 1)
                    return (resp.status == 204), ms, (resp.status != 204)

            sock.connect((target_ip, 80))
            req_bytes = (
                f"GET /generate_204 HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: JackTrace/2.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(req_bytes)
            head = sock.recv(1024).decode("latin-1", errors="replace")
            ms = round((time.perf_counter() - t1) * 1000.0, 1)
            m = re.match(r"^HTTP/\d\.\d\s+(\d{3})", head)
            if not m:
                return False, None, False
            code = int(m.group(1))
            if code == 204:
                return True, ms, False
            if 200 <= code < 400:
                return False, ms, True
            return False, ms, False
    except OSError:
        return False, None, False


def _probe_ipv6_slaac(iface: str) -> Tuple[str, str, bool]:
    """Query global IPv6 address (SLAAC/DHCPv6) and default IPv6 router on `iface`."""
    if os.name == "nt" or not iface:
        return "—", "—", False

    ipv6_global = "—"
    ipv6_gw = "—"

    rc, out = _run_cmd(["ip", "-j", "-6", "addr", "show", "dev", iface, "scope", "global"], timeout=1.5)
    if rc == 0 and out:
        try:
            arr = json.loads(out)
            for item in arr:
                for ai in item.get("addr_info", []):
                    local = ai.get("local", "")
                    plen = ai.get("prefixlen", 64)
                    if local and not local.lower().startswith("fe80:"):
                        ipv6_global = f"{local}/{plen}"
                        break
                if ipv6_global != "—":
                    break
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    rc_r, rout = _run_cmd(["ip", "-j", "-6", "route", "show", "default", "dev", iface], timeout=1.5)
    if rc_r == 0 and rout:
        try:
            routes = json.loads(rout)
            for r in routes:
                if r.get("gateway"):
                    ipv6_gw = r["gateway"]
                    break
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    return ipv6_global, ipv6_gw, (ipv6_global != "—")


def _probe_ntp_via_iface(
    iface: str,
    dns_server: str,
    ntp_host: str = "pool.ntp.org",
    timeout: float = 1.2,
) -> Tuple[bool, Optional[float], str]:
    """Send a minimal SNTPv3 UDP/123 probe bound to `iface` to verify NTP reachability."""
    target_ip: Optional[str] = None
    try:
        ipaddress.IPv4Address(ntp_host)
        target_ip = ntp_host
    except ValueError:
        _, target_ip = _resolve_dns_via_iface(ntp_host, dns_server, iface, timeout=min(1.0, timeout))
        if not target_ip and os.name == "nt":
            try:
                target_ip = socket.gethostbyname(ntp_host)
            except OSError:
                target_ip = None

    if not target_ip:
        return False, None, ntp_host

    pkt = b"\x1b" + b"\x00" * 47  # LI=0, VN=3, Mode=3 (Client)
    t0 = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            if os.name != "nt" and not _bind_sock_to_iface(sock, iface):
                return False, None, ntp_host
            sock.sendto(pkt, (target_ip, 123))
            resp, _ = sock.recvfrom(128)
            if len(resp) >= 48 and (resp[0] & 0x07) == 4 and 1 <= resp[1] <= 15:
                rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                return True, rtt_ms, ntp_host
    except OSError:
        pass
    return False, None, ntp_host


def probe_l3_connectivity(iface: str, carrier_up: bool) -> L3Connectivity:
    if not carrier_up:
        return L3Connectivity(dhcp_status="Link Down")

    ipv4 = "—"
    cidr = "—"
    dhcp_status = "Waiting for DHCP..."

    rc, addr_out = _run_cmd(["ip", "-j", "-4", "addr", "show", "dev", iface], timeout=2.0)
    if rc == 0 and addr_out:
        try:
            arr = json.loads(addr_out)
            for item in arr:
                for ai in item.get("addr_info", []):
                    local_ip = ai.get("local", "")
                    plen = ai.get("prefixlen", "")
                    if local_ip:
                        ipv4 = local_ip
                        cidr = f"{local_ip}/{plen}"
                        if local_ip.startswith("169.254."):
                            dhcp_status = "APIPA Self-Assigned (No DHCP Offer!)"
                        else:
                            dhcp_status = "Bound (Dynamic)" if ai.get("dynamic") else "Static / Bound"
                        break
        except json.JSONDecodeError:
            pass

    # Default gateway on iface (fallback to global default route)
    gw_ip = "—"
    for rcmd in (
        ["ip", "-j", "-4", "route", "show", "default", "dev", iface],
        ["ip", "-j", "-4", "route", "show", "default"],
    ):
        rc, rout = _run_cmd(rcmd, timeout=2.0)
        if rc == 0 and rout:
            try:
                routes = json.loads(rout)
                for r in routes:
                    if r.get("gateway"):
                        gw_ip = r["gateway"]
                        break
                if gw_ip != "—":
                    break
            except json.JSONDecodeError:
                pass

    # DNS server scoped to `iface` (skipping systemd-resolved 127.0.0.53 / loopback)
    dns_srv = _detect_iface_dns(iface)

    gw_ms = _ping_single_ms(gw_ip, iface) if gw_ip != "—" else None

    dns_ms: Optional[float] = None
    internet_ok = False
    http_ms: Optional[float] = None
    captive = False
    ipv6_global, ipv6_gw, ipv6_slaac_ok = _probe_ipv6_slaac(iface)
    ntp_ok = False
    ntp_rtt_ms: Optional[float] = None
    ntp_server = "—"

    if ipv4 != "—" and not ipv4.startswith("169.254."):
        if os.name != "nt":
            dns_ms, _ = _resolve_dns_via_iface("one.one.one.one", dns_srv, iface, timeout=1.5)
            internet_ok, http_ms, captive = _probe_http_204_via_iface(iface, dns_srv, timeout=1.8)
            cache_k = (iface, ipv4)
            now_m = time.monotonic()
            cached_ntp = _NTP_CACHE.get(cache_k)
            if cached_ntp and (now_m - cached_ntp[0]) < 30.0:
                ntp_ok, ntp_rtt_ms, ntp_server = cached_ntp[1]
            else:
                ntp_ok, ntp_rtt_ms, ntp_server = _probe_ntp_via_iface(iface, dns_srv, timeout=1.2)
                if len(_NTP_CACHE) >= 64:
                    stale = [k for k, v in _NTP_CACHE.items() if (now_m - v[0]) >= 30.0]
                    for k in stale:
                        _NTP_CACHE.pop(k, None)
                    while len(_NTP_CACHE) >= 64:
                        _NTP_CACHE.pop(next(iter(_NTP_CACHE)))
                _NTP_CACHE[cache_k] = (now_m, (ntp_ok, ntp_rtt_ms, ntp_server))
        else:
            t0 = time.perf_counter()
            try:
                socket.getaddrinfo("one.one.one.one", 80, socket.AF_INET)
                dns_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            except OSError:
                dns_ms = None

            t1 = time.perf_counter()
            try:
                req = urllib.request.Request(
                    "http://connectivitycheck.gstatic.com/generate_204",
                    headers={"User-Agent": "JackTrace/2.0"},
                )
                with urllib.request.urlopen(req, timeout=1.8) as resp:
                    http_ms = round((time.perf_counter() - t1) * 1000.0, 1)
                    if resp.status == 204:
                        internet_ok = True
                    else:
                        captive = True
            except Exception:
                internet_ok = False

    return L3Connectivity(
        ipv4_address=ipv4,
        subnet_cidr=cidr,
        dhcp_status=dhcp_status,
        gateway_ip=gw_ip,
        gateway_ping_ms=gw_ms,
        dns_server=dns_srv,
        dns_resolve_ms=dns_ms,
        internet_ok=internet_ok,
        http_probe_ms=http_ms,
        captive_portal=captive,
        ipv6_global=ipv6_global,
        ipv6_gateway=ipv6_gw,
        ipv6_slaac_ok=ipv6_slaac_ok,
        ntp_ok=ntp_ok,
        ntp_rtt_ms=ntp_rtt_ms,
        ntp_server=ntp_server,
    )


def run_line_stress_test(iface: str, target_ip: str, count: int = 20) -> StressTestResult:
    """Send a rapid burst of ICMP echo requests while monitoring PHY CRC error counters."""
    crc_before = _read_sysfs_int(iface, "statistics/rx_crc_errors", 0)
    cmd = ["ping", "-c", str(count), "-i", "0.2", "-W", "1"]
    if iface and os.name != "nt":
        cmd.extend(["-I", iface])
    cmd.extend(["--", target_ip])

    rc, out = _run_cmd(cmd, timeout=max(8.0, count * 0.4 + 2.0))
    crc_after = _read_sysfs_int(iface, "statistics/rx_crc_errors", 0)
    crc_delta = max(0, crc_after - crc_before)

    tx, rx, loss = count, 0, 100.0
    m_stat = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received.*?([\d.]+)%\s+packet loss", out)
    if m_stat:
        tx = int(m_stat.group(1))
        rx = int(m_stat.group(2))
        loss = float(m_stat.group(3))

    min_ms = avg_ms = max_ms = None
    m_rtt = re.search(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)/", out)
    if m_rtt:
        min_ms = round(float(m_rtt.group(1)), 2)
        avg_ms = round(float(m_rtt.group(2)), 2)
        max_ms = round(float(m_rtt.group(3)), 2)

    if rx > 0 and loss == 0.0 and crc_delta == 0:
        verdict = "PASS (0% Loss, 0 CRC Errors)"
    elif rx > 0:
        verdict = f"WARN ({loss}% Loss, {crc_delta} CRC Errors)"
    else:
        verdict = "FAIL (Target Unreachable)"

    return StressTestResult(
        running=False,
        completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        target_ip=target_ip,
        packets_sent=tx,
        packets_received=rx,
        loss_percent=loss,
        min_ms=min_ms,
        avg_ms=avg_ms,
        max_ms=max_ms,
        crc_delta=crc_delta,
        verdict=verdict,
    )
