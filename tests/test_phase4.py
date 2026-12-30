import io
import json
import os
import re
import struct
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.audit import AuditStore
from app.autotest import evaluate_autotest
from app.main import TesterRuntime as _Runtime
from app.main import app, runtime
from app.models import (
    AutoTestJobProfile,
    L3Connectivity,
    LinkTelemetry,
    PhyWiringState,
    PoeTelemetry,
    SecurityReportState,
    SwitchNeighbor,
    TdrReportState,
    VlanAndNacTelemetry,
)
from app.net_config import StaticIpv4Manager
from app.probes import (
    invalidate_sfp_dom_cache,
    parse_ethtool_module_dom,
    probe_l3_connectivity,
    read_link_telemetry,
    read_sfp_dom,
)
from app.sniffer import matches_pcap_filter, prune_pcap_directory
from app.snmp_client import (
    _enc_int,
    _enc_tlv,
    _snmp_walk_table,
    decode_oid,
    encode_oid,
    encode_snmp_v2c_getbulk_request,
)
from app.system_ctrl import build_diagnostics_bundle_zip

BASE_DIR = Path(__file__).resolve().parent.parent


def _build_snmp_get_response(req_id: int, pairs: list[tuple[str, object]], err_status: int = 0) -> bytes:
    vbs = []
    for oid, val in pairs:
        if val is None:
            v_tlv = b"\x82\x00"  # endOfMibView
        elif isinstance(val, int):
            v_tlv = _enc_int(val)
        else:
            v_tlv = _enc_tlv(0x04, str(val).encode("utf-8"))
        vbs.append(_enc_tlv(0x30, encode_oid(oid) + v_tlv))
    pdu_body = _enc_int(req_id) + _enc_int(err_status) + _enc_int(0) + _enc_tlv(0x30, b"".join(vbs))
    msg_body = _enc_int(1) + _enc_tlv(0x04, b"public") + _enc_tlv(0xA2, pdu_body)
    return _enc_tlv(0x30, msg_body)


def test_backend_router_split_and_static_mime_types():
    routers_dir = BASE_DIR / "app" / "routers"
    for name in ("core.py", "system.py", "diagnostics.py", "wifi.py", "audit.py", "pentest_serial.py"):
        assert (routers_dir / name).is_file()

    main_lines = (BASE_DIR / "app" / "main.py").read_text(encoding="utf-8").splitlines()
    assert len(main_lines) < 1000
    assert _Runtime is not None
    assert runtime is not None

    with TestClient(app) as client:
        r_app = client.get("/static/app.js?v=6.3")
        r_state = client.get("/static/js/state.js?v=6.3")
        assert r_app.status_code == 200
        assert r_state.status_code == 200
        assert "javascript" in r_app.headers.get("content-type", "").lower()
        assert "javascript" in r_state.headers.get("content-type", "").lower()


def test_snmp_v2c_getbulk_encode_walk_and_getnext_fallback():
    pkt = encode_snmp_v2c_getbulk_request("public", ["1.3.6.1.2.1.2.2.1.2"], req_id=42, non_repeaters=0, max_repetitions=16)
    assert b"\xa5" in pkt  # GETBULK PDU tag

    sent_tags: list[int] = []

    class _FakeBulkSock:
        def __init__(self):
            self.last_req_id = 42

        def settimeout(self, _t):
            pass

        def sendto(self, data: bytes, _addr):
            # Extract PDU tag by searching for 0xA5 vs 0xA1 and echo request-id
            sent_tags.append(0xA5 if b"\xa5" in data else 0xA1)
            from app.snmp_client import _dec_tlv, _dec_ber_value
            _, msg_body, _ = _dec_tlv(data, 0)
            pos = 0
            _, _, pos = _dec_tlv(msg_body, pos)
            _, _, pos = _dec_tlv(msg_body, pos)
            _, pdu_body, _ = _dec_tlv(msg_body, pos)
            t_req, v_req, _ = _dec_tlv(pdu_body, 0)
            self.last_req_id = int(_dec_ber_value(t_req, v_req))

        def recvfrom(self, _bufsize: int):
            if len(sent_tags) == 1:
                resp = _build_snmp_get_response(
                    self.last_req_id,
                    [
                        ("1.3.6.1.2.1.2.2.1.2.1", "Gi1/0/1"),
                        ("1.3.6.1.2.1.2.2.1.2.2", "Gi1/0/2"),
                        ("1.3.6.1.2.1.2.2.1.3.1", 6),  # left subtree -> stop
                    ],
                )
                return resp, ("10.0.0.1", 161)
            return _build_snmp_get_response(self.last_req_id, []), ("10.0.0.1", 161)

    res_bulk, method_bulk = _snmp_walk_table(_FakeBulkSock(), "10.0.0.1", "public", "1.3.6.1.2.1.2.2.1.2")
    assert method_bulk == "GETBULK"
    assert res_bulk == {1: "Gi1/0/1", 2: "Gi1/0/2"}

    # Fallback to GETNEXT when GETBULK returns non-zero err_status
    calls = {"n": 0}

    class _FakeFallbackSock:
        def __init__(self):
            self.last_req_id = 1

        def sendto(self, data: bytes, _addr):
            calls["n"] += 1
            from app.snmp_client import _dec_tlv, _dec_ber_value
            _, msg_body, _ = _dec_tlv(data, 0)
            pos = 0
            _, _, pos = _dec_tlv(msg_body, pos)
            _, _, pos = _dec_tlv(msg_body, pos)
            _, pdu_body, _ = _dec_tlv(msg_body, pos)
            t_req, v_req, _ = _dec_tlv(pdu_body, 0)
            self.last_req_id = int(_dec_ber_value(t_req, v_req))

        def recvfrom(self, _bufsize: int):
            idx = calls["n"]
            if idx == 1:
                return _build_snmp_get_response(self.last_req_id, [], err_status=5), ("10.0.0.1", 161)
            if idx == 2:
                return _build_snmp_get_response(self.last_req_id, [("1.3.6.1.2.1.2.2.1.2.5", "Eth1/5")]), ("10.0.0.1", 161)
            return _build_snmp_get_response(self.last_req_id, [("1.3.6.1.2.1.2.2.1.3.1", 6)]), ("10.0.0.1", 161)

    res_next, method_next = _snmp_walk_table(_FakeFallbackSock(), "10.0.0.1", "public", "1.3.6.1.2.1.2.2.1.2")
    assert method_next == "GETNEXT"
    assert res_next == {5: "Eth1/5"}


def test_sfp_dom_parser_thresholds_and_cache(monkeypatch):
    healthy_out = """
    Transceiver type                          : SFP or SFP+ - 10GBASE-SR
    Vendor name                               : FINISAR CORP.
    Vendor PN                                 : FTLX8574D3BCV
    Laser wavelength                          : 850.00 nm
    Laser output power                        : 0.5620 mW / -2.50 dBm
    Receiver signal average optical power     : 0.3160 mW / -5.00 dBm
    Module temperature                        : 38.50 degrees C / 101.30 degrees F
    Module voltage                            : 3.3100 V
    """
    dom_ok = parse_ethtool_module_dom(healthy_out)
    assert dom_ok.present is True
    assert dom_ok.status == "OK"
    assert dom_ok.vendor == "FINISAR CORP."
    assert dom_ok.wavelength_nm == 850.0
    assert dom_ok.tx_power_dbm == -2.5
    assert dom_ok.rx_power_dbm == -5.0
    assert dom_ok.temp_c == 38.5

    warn_out = healthy_out.replace("-5.00 dBm", "-19.50 dBm")
    assert parse_ethtool_module_dom(warn_out).status == "WARN"

    alarm_out = healthy_out.replace("-5.00 dBm", "-26.20 dBm")
    assert parse_ethtool_module_dom(alarm_out).status == "ALARM"

    assert parse_ethtool_module_dom("Cannot get module EEPROM information: Operation not supported").present is False

    invalidate_sfp_dom_cache()
    calls = {"count": 0}

    def fake_run(cmd, timeout=2.0):
        calls["count"] += 1
        return 0, healthy_out

    monkeypatch.setattr("app.probes.os.name", "posix")
    monkeypatch.setattr("app.probes._run_cmd", fake_run)
    d1 = read_sfp_dom("eth0")
    d2 = read_sfp_dom("eth0")
    assert d1.present and d2.present
    assert calls["count"] == 1
    invalidate_sfp_dom_cache()
    read_sfp_dom("eth0")
    assert calls["count"] == 2


def test_live_mode_mocked_probes_and_dhcp_renew(monkeypatch):
    # 1. Mocked live read_link_telemetry (2.5GbE healthy vs 100M downshift vs down)
    ethtool_2500 = """
    Settings for enp1s0:
        Advertised link modes:  1000baseT/Full 2500baseT/Full
        Link partner advertised link modes: 1000baseT/Full 2500baseT/Full
        Speed: 2500Mb/s
        Duplex: Full
        Auto-negotiation: on
        MDI-X: off (auto)
        master-slave status: slave
        Link detected: yes
    """

    def fake_sysfs_up(_if, leaf, default=""):
        return {
            "operstate": "up",
            "carrier": "1",
            "address": "02:aa:bb:cc:dd:ee",
        }.get(leaf, default)

    monkeypatch.setattr("app.probes._read_sysfs", fake_sysfs_up)
    monkeypatch.setattr("app.probes._read_sysfs_int", lambda _if, leaf, default=0: 42 if "packets" in leaf else 0)
    monkeypatch.setattr("app.probes._run_cmd", lambda cmd, timeout=2.0: (0, ethtool_2500))
    monkeypatch.setattr("app.probes.read_phy_wiring_sync", lambda *a, **k: PhyWiringState(supported=True, mdix_state="MDI"))
    monkeypatch.setattr("app.probes.read_sfp_dom", lambda _if: parse_ethtool_module_dom(""))

    lnk = read_link_telemetry("enp1s0")
    assert lnk.carrier_up is True
    assert lnk.speed_mbps == 2500
    assert lnk.pair_downshift_suspected is False

    ethtool_downshift = ethtool_2500.replace("Speed: 2500Mb/s", "Speed: 100Mb/s")
    monkeypatch.setattr("app.probes._run_cmd", lambda cmd, timeout=2.0: (0, ethtool_downshift))
    lnk_ds = read_link_telemetry("enp1s0")
    assert lnk_ds.pair_downshift_suspected is True

    # 2. Mocked live probe_l3_connectivity (IPv4 + IPv6 SLAAC + NTP + HTTP 204)
    def fake_l3_cmd(cmd, timeout=2.0):
        joined = " ".join(cmd)
        if "-4 addr show" in joined:
            return 0, json.dumps([{"addr_info": [{"local": "10.20.30.40", "prefixlen": 24, "dynamic": True}]}])
        if "-4 route show default" in joined:
            return 0, json.dumps([{"gateway": "10.20.30.1"}])
        if "-6 addr show" in joined:
            return 0, json.dumps([{"addr_info": [{"local": "2001:db8:20::40", "prefixlen": 64}]}])
        if "-6 route show default" in joined:
            return 0, json.dumps([{"gateway": "fe80::1"}])
        return -1, ""

    monkeypatch.setattr("app.probes.os.name", "posix")
    monkeypatch.setattr("app.probes._run_cmd", fake_l3_cmd)
    monkeypatch.setattr("app.probes._ping_single_ms", lambda ip, _if="": 1.2)
    monkeypatch.setattr("app.probes._resolve_dns_via_iface", lambda h, d, i, timeout=1.5: (3.4, "1.1.1.1"))
    monkeypatch.setattr("app.probes._probe_http_204_via_iface", lambda i, d, timeout=1.8: (True, 11.5, False))
    monkeypatch.setattr("app.probes._probe_ntp_via_iface", lambda i, d, timeout=1.2: (True, 8.9, "pool.ntp.org"))

    l3 = probe_l3_connectivity("enp1s0", carrier_up=True)
    assert l3.ipv4_address == "10.20.30.40"
    assert l3.gateway_ping_ms == 1.2
    assert l3.internet_ok is True
    assert l3.ipv6_slaac_ok is True
    assert l3.ipv6_global == "2001:db8:20::40/64"
    assert l3.ntp_ok is True
    assert l3.ntp_rtt_ms == 8.9

    # 3. DHCP renew DORA timing (demo route + unmanaged Linux fallback)
    with TestClient(app) as client:
        res = client.post("/api/net/dhcp-renew", json={})
        assert res.status_code == 200
        body = res.json()
        assert body["l3"]["dhcp_dora_ms"] is not None

    monkeypatch.setattr("app.net_config.os.name", "posix")
    monkeypatch.setattr("app.net_config._run_nmcli", lambda args, timeout=8.0: (0, "") if "reapply" in args else (1, ""))
    mgr = StaticIpv4Manager()
    st, dora_ms = mgr.renew_dhcp("end0", demo_mode=False)
    assert "DHCP Renewed" in st.status
    assert dora_ms >= 0.0
    assert mgr.last_dora_ms == dora_ms


def test_customizable_job_profile_persistence_and_autotest_eval(tmp_path):
    db_file = tmp_path / "phase4_audit.db"
    store = AuditStore(db_path=db_file)
    spec = AutoTestJobProfile(
        min_speed_mbps=2500,
        require_poe=True,
        expected_native_vlan=40,
        expected_voice_vlan=140,
        max_gateway_rtt_ms=10.0,
        require_ipv6=True,
        require_ntp=True,
    )
    store.set_job_profile(spec)
    reopened = AuditStore(db_path=db_file)
    loaded = reopened.get_job_profile()
    assert loaded.min_speed_mbps == 2500
    assert loaded.require_poe is True
    assert loaded.expected_native_vlan == 40

    # Fail when speed is only 1000M and PoE is disabled vs 2500M + PoE spec
    link_1g = LinkTelemetry(iface="eth0", carrier_up=True, speed_mbps=1000, duplex="Full", phy_wiring=PhyWiringState(verdict="PASS"))
    sw = SwitchNeighbor(detected=True, switch_name="SW1", port_id="1/1", protocols=["LLDP"])
    vlan = VlanAndNacTelemetry(native_vlan=40, voice_vlan=140)
    l3 = L3Connectivity(ipv4_address="10.0.0.10", subnet_cidr="10.0.0.10/24", gateway_ip="10.0.0.1", gateway_ping_ms=2.0, dns_server="1.1.1.1", dns_resolve_ms=3.0, internet_ok=True, http_probe_ms=10.0, ipv6_slaac_ok=False, ntp_ok=False)
    sec = SecurityReportState(score=96, grade="A")

    res_fail = evaluate_autotest(
        link_1g, sw, vlan, l3, TdrReportState(), sec,
        poe=PoeTelemetry(enabled=False),
        job_profile=loaded,
    )
    assert res_fail.verdict == "FAIL"
    assert any(st.key == "link" and st.status == "FAIL" for st in res_fail.steps)
    assert any(st.key == "switch" and st.status == "FAIL" for st in res_fail.steps)
    assert any(st.key == "dhcp" and st.status == "WARN" for st in res_fail.steps)
    assert any(st.key == "wan" and st.status == "WARN" for st in res_fail.steps)

    # API roundtrip in Demo Mode
    orig_store = runtime.audit_store
    runtime.audit_store = store
    try:
        with TestClient(app) as client:
            r_get = client.get("/api/audit/job/profile")
            assert r_get.status_code == 200
            assert r_get.json()["min_speed_mbps"] == 2500

            r_post = client.post("/api/audit/job/profile", json={"min_speed_mbps": 1000, "require_poe": True})
            assert r_post.status_code == 200
            assert r_post.json()["audit"]["profile"]["min_speed_mbps"] == 1000
    finally:
        runtime.audit_store = orig_store


def test_pcap_filter_presets_and_directory_pruning(tmp_path, monkeypatch):
    # Tagged LLDP frame (0x8100 VLAN 10 -> 0x88CC)
    lldp_tagged = b"\x01\x80\xc2\x00\x00\x0e" + b"\x02\x00\x00\x00\x00\x01" + struct.pack("!HHHH", 0x8100, 10, 0x88CC, 0) + b"\x00" * 16
    assert matches_pcap_filter(lldp_tagged, "all") is True
    assert matches_pcap_filter(lldp_tagged, "l2_control") is True
    assert matches_pcap_filter(lldp_tagged, "dhcp_arp_dns") is False

    # IPv4 UDP DNS query (port 53)
    ipv4_hdr = bytes([0x45, 0, 0, 40, 0, 1, 0, 0, 64, 17, 0, 0]) + b"\x0a\x00\x00\x02" + b"\x08\x08\x08\x08"
    udp_dns = struct.pack("!HHHH", 51234, 53, 20, 0) + b"\x00" * 12
    dns_frame = b"\xff\xff\xff\xff\xff\xff" + b"\x02\x00\x00\x00\x00\x02" + struct.pack("!H", 0x0800) + ipv4_hdr + udp_dns
    assert matches_pcap_filter(dns_frame, "dhcp_arp_dns") is True
    assert matches_pcap_filter(dns_frame, "l2_control") is False
    assert matches_pcap_filter(dns_frame, "icmp_tcp_syn") is False

    # IPv4 TCP SYN (flags & 0x02)
    ipv4_tcp_hdr = bytes([0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0]) + b"\x0a\x00\x00\x02" + b"\x0a\x00\x00\x01"
    tcp_syn = struct.pack("!HHIIBBHHH", 50000, 443, 1, 0, 0x50, 0x02, 8192, 0, 0)
    syn_frame = b"\xff\xff\xff\xff\xff\xff" + b"\x02\x00\x00\x00\x00\x02" + struct.pack("!H", 0x0800) + ipv4_tcp_hdr + tcp_syn
    assert matches_pcap_filter(syn_frame, "icmp_tcp_syn") is True
    assert matches_pcap_filter(syn_frame, "dhcp_arp_dns") is False

    # Directory pruning removes oldest files over count cap
    for idx in range(5):
        f = tmp_path / f"jacktrace_000{idx}.pcap"
        f.write_bytes(b"\x00" * 64)
        os.utime(f, (1000 + idx, 1000 + idx))
    removed = prune_pcap_directory(tmp_path, max_files=2, max_total_bytes=1024 * 1024)
    assert removed == 3
    remaining = sorted(p.name for p in tmp_path.glob("jacktrace_*.pcap"))
    assert remaining == ["jacktrace_0003.pcap", "jacktrace_0004.pcap"]

    monkeypatch.setattr("app.main.DATA_DIR", tmp_path)
    with TestClient(app) as client:
        res = client.post("/api/audit/pcap/start", json={"duration_sec": 15, "filter_preset": "dhcp_arp_dns"})
        assert res.status_code == 200
        pc = res.json()["audit"]["pcap"]
        assert pc["filter_preset"] == "dhcp_arp_dns"
        assert pc["filter_label"] == "DHCP / ARP / DNS"


def test_diagnostics_zip_redaction_and_auth_gate():
    sample_snap = {
        "snmp": {"community": "supersecret_rw"},
        "sync": {"webhook_token": "tok_live_123", "netbox_token": "nb_live_456"},
        "audit": {"qr_svg_data_uri": "data:image/svg+xml;base64,AAA"},
    }
    raw_zip = build_diagnostics_bundle_zip(sample_snap, iface="eth0", wifi_iface="wlan0")
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        names = set(zf.namelist())
        assert "snapshot_redacted.json" in names
        assert "system_info.txt" in names
        snap_json = zf.read("snapshot_redacted.json").decode("utf-8")
        assert "supersecret_rw" not in snap_json
        assert "tok_live_123" not in snap_json
        assert "nb_live_456" not in snap_json
        assert "***REDACTED***" in snap_json
        assert "[omitted]" in snap_json

    with TestClient(app) as client:
        r_local = client.get("/api/system/diag.zip")
        assert r_local.status_code == 200
        assert r_local.headers.get("content-type") == "application/zip"

    orig_allow = runtime.auth_mgr.allow_unauth_lan
    runtime.auth_mgr.allow_unauth_lan = False
    try:
        with TestClient(app, client=("192.0.2.50", 54321)) as remote_client:
            assert remote_client.get("/api/system/diag.zip").status_code == 401
    finally:
        runtime.auth_mgr.allow_unauth_lan = orig_allow


def test_frontend_es_modules_and_window_handler_completeness():
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    assert '<script type="module" src="/static/app.js?v=6.9"></script>' in html
    assert 'id="btn-job-profile"' in html
    assert 'id="job-profile-modal"' in html
    assert 'id="pcap-filter-bar"' in html
    assert 'id="btn-dhcp-renew"' in html
    assert 'id="btn-sys-diag"' in html
    assert 'id="sw-sfp-row"' in html

    js_files = [BASE_DIR / "static" / "app.js"] + sorted((BASE_DIR / "static" / "js").glob("*.js"))
    assert len(js_files) == 8

    # Hex keypad check
    kb_js = (BASE_DIR / "static" / "js" / "keyboard.js").read_text(encoding="utf-8")
    assert "kb-hexpad" in kb_js
    assert "S.kbMode === 'hex'" in kb_js

    # Verify every inline HTML / dynamic template handler is exported on window
    ignore = {"if", "event", "document", "window"}
    called: set[str] = set()
    for src in [html] + [p.read_text(encoding="utf-8") for p in js_files]:
        for m in re.finditer(r'on(?:click|change|keydown|input|keyup)="([^"]+)"', src):
            cleaned_attr = re.sub(r"\$\{[^}]+\}", "X", m.group(1))
            for fn in re.findall(r"(?<![.\w])([A-Za-z_][A-Za-z0-9_]*)\s*\(", cleaned_attr):
                if fn not in ignore and not cleaned_attr.startswith(f"if({fn}"):
                    called.add(fn)

    app_js = (BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")
    m_win = re.search(r"Object\.assign\(Object\.create\(null\),\s*\{(.*?)\}\s*\);", app_js, re.S)
    assert m_win is not None
    exported = {tok.split(":")[0].strip() for tok in m_win.group(1).split(",") if tok.strip()}
    missing = sorted(called - exported)
    assert not missing, f"Inline HTML handlers missing from window export: {missing}"
