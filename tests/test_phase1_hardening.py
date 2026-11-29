import asyncio
import contextlib
import re
import socket
import struct
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app.audit import AuditStore, get_or_create_hotspot_password
from app.auth import LanAuthManager
from app.main import app, runtime
from app.models import LinkTelemetry
from app.net_config import validate_wired_iface
from app.probes import (
    _build_dns_a_query,
    _parse_dns_a_response,
    clean_switch_model_and_vendor,
    parse_lldpcli_json,
)


def test_link_down_snapshot_preserves_serial_state(monkeypatch, tmp_path: Path):
    async def _run():
        orig_demo = runtime.demo_mode
        orig_store = runtime.audit_store
        try:
            runtime.audit_store = AuditStore(db_path=tmp_path / "serial_linkdown.db")
            runtime.demo_mode = False
            runtime.serial_mgr.connect("/dev/ttyS0", baud=115200, demo_mode=True)
            monkeypatch.setattr(
                "app.main.read_link_telemetry",
                lambda iface: LinkTelemetry(iface=iface, carrier_up=False, operstate="down"),
            )
            snap = await runtime.collect_snapshot()
            assert snap.link.carrier_up is False
            assert snap.serial.connected is True
            assert snap.serial.port == "/dev/ttyS0"
        finally:
            runtime.serial_mgr.disconnect()
            runtime.demo_mode = orig_demo
            runtime.audit_store = orig_store

    asyncio.run(_run())


def test_continuous_pcap_sets_continuous_flag(tmp_path: Path):
    with TestClient(app) as client:
        orig_store = runtime.audit_store
        orig_pcap_path = runtime.sniffer._pcap_path
        runtime.audit_store = AuditStore(db_path=tmp_path / "pcap_cont.db")
        try:
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})
            r = client.post("/api/audit/pcap/start", json={"duration_sec": 0})
            assert r.status_code == 200
            pcap = r.json()["audit"]["pcap"]
            assert pcap["capturing"] is True
            assert pcap["continuous"] is True

            r_stop = client.post("/api/audit/pcap/stop")
            assert r_stop.status_code == 200
            assert r_stop.json()["audit"]["pcap"]["capturing"] is False
        finally:
            runtime.sniffer.stop_pcap_capture()
            if runtime.sniffer._pcap_path and Path(runtime.sniffer._pcap_path).exists():
                Path(runtime.sniffer._pcap_path).unlink(missing_ok=True)
            runtime.sniffer._pcap_path = orig_pcap_path
            runtime.audit_store = orig_store


def test_tdr_nvp_calibration_survives_link_plugin(monkeypatch, tmp_path: Path):
    async def _run():
        orig_demo = runtime.demo_mode
        orig_store = runtime.audit_store
        orig_prev = runtime._prev_carrier
        orig_cable = runtime.tdr_cable_type
        orig_nvp = runtime.tdr_nvp_pct
        try:
            runtime.audit_store = AuditStore(db_path=tmp_path / "tdr_preserve.db")
            runtime.demo_mode = False
            runtime._prev_carrier = False
            runtime.tdr_cable_type = "Cat6A (76%)"
            runtime.tdr_nvp_pct = 76.0
            monkeypatch.setattr(
                "app.main.read_link_telemetry",
                lambda iface: LinkTelemetry(iface=iface, carrier_up=True, operstate="up", speed_mbps=1000),
            )
            monkeypatch.setattr(
                "app.main.probe_l3_connectivity",
                lambda iface, up: runtime._cached_l3,
            )
            snap = await runtime.collect_snapshot(force_l3=True)
            assert snap.tdr.cable_type == "Cat6A (76%)"
            assert snap.tdr.nvp_pct == 76.0
        finally:
            runtime.demo_mode = orig_demo
            runtime.audit_store = orig_store
            runtime._prev_carrier = orig_prev
            runtime.tdr_cable_type = orig_cable
            runtime.tdr_nvp_pct = orig_nvp

    asyncio.run(_run())


def test_wired_iface_validation_supports_end0_and_enabcm():
    assert validate_wired_iface("eth0") == "eth0"
    assert validate_wired_iface("end0") == "end0"
    assert validate_wired_iface("enabcm6e4ei0") == "enabcm6e4ei0"
    for bad in ("wlan0", "wlo1", "wlp0s20f3", "lo", "br0", ""):
        try:
            validate_wired_iface(bad)
            raise AssertionError(f"Expected ValueError for {bad!r}")
        except ValueError:
            pass


def test_switch_vendor_and_malformed_lldp_json():
    model, vendor = clean_switch_model_and_vendor("Linux 6.1 jlink-debug-appliance")
    assert vendor != "HPE / Aruba"

    model_aruba, vendor_aruba = clean_switch_model_and_vendor("HPE OfficeConnect JL255A Switch")
    assert vendor_aruba == "HPE / Aruba"
    assert "JL255A" in model_aruba

    sw, poe, vlan, vname, voice = parse_lldpcli_json("{not valid json", "eth0")
    assert sw.detected is False
    assert poe.supported is False
    assert vlan is None
    assert voice is None


def test_dns_a_packet_roundtrip_and_pointer_compression():
    txid = 0x1A2B
    pkt = _build_dns_a_query("one.one.one.one", txid)
    assert len(pkt) > 12

    # Build a synthetic DNS response echoing question + compressed answer pointer (0xC00C) -> 1.1.1.1
    q_section = pkt[12:]
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("1.1.1.1")
    resp = header + q_section + answer

    assert _parse_dns_a_response(resp, txid) == "1.1.1.1"
    assert _parse_dns_a_response(resp, txid + 1) is None


def test_audit_wal_and_csv_formula_escaping(tmp_path: Path):
    db_file = tmp_path / "wal_test.db"
    store = AuditStore(db_path=db_file)
    with contextlib.closing(store._connect()) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"

    snap = runtime.latest_snapshot.model_copy(deep=True)
    saved = store.save_snapshot(snap, custom_label="=HYPERLINK()", notes="+cmd|calc")
    assert saved.drop_label == "=HYPERLINK()"
    csv_out = store.generate_csv_text()
    assert "'=HYPERLINK()" in csv_out
    assert "'+cmd|calc" in csv_out


def test_hotspot_password_is_non_default(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("NETTESTER_AP_PASS", raising=False)
    pw_path = tmp_path / "hotspot_pass.txt"
    pw1 = get_or_create_hotspot_password(path=pw_path)
    pw2 = get_or_create_hotspot_password(path=pw_path)
    assert pw1 == pw2
    assert len(pw1) >= 8
    assert pw1.lower() != "jacktrace"


def test_lan_auth_middleware_and_ws_origin_guard(tmp_path: Path):
    mgr = LanAuthManager()
    assert mgr.is_local_host("127.0.0.1") is True
    assert mgr.is_local_host("::1") is True
    assert mgr.is_local_host("192.168.1.55") is False

    ws_ok = SimpleNamespace(headers={"origin": "http://172.24.10.84:8080", "host": "172.24.10.84:8080"})
    ws_evil = SimpleNamespace(headers={"origin": "https://evil.example", "host": "172.24.10.84:8080"})
    assert mgr.validate_ws_origin(ws_ok) is True
    assert mgr.validate_ws_origin(ws_evil) is False

    # Simulate remote LAN client against FastAPI TestClient
    orig_client = None
    with TestClient(app, client=("192.168.1.99", 54321)) as remote_client:
        orig_store = runtime.audit_store
        runtime.audit_store = AuditStore(db_path=tmp_path / "auth_test.db")
        try:
            r_stat = remote_client.get("/api/auth/status")
            assert r_stat.status_code == 200
            assert r_stat.json()["pin_required"] is True
            assert r_stat.json()["pin"] is None

            # Remote unauthenticated calls must fail with 401
            assert remote_client.get("/api/snapshot").status_code == 401
            assert remote_client.post("/api/system/power", json={"action": "reboot"}).status_code == 401
            assert remote_client.get("/api/audit/report.pdf").status_code == 401

            # QR portal token unlocks read-only PDF download
            r_pdf = remote_client.get(f"/api/audit/report.pdf?token={runtime.auth_mgr.portal_token}")
            assert r_pdf.status_code == 200

            # Wrong PIN -> 401, Valid PIN -> 200 + session cookie unlocks API
            assert remote_client.post("/api/auth/login", json={"pin": "000000" if runtime.auth_mgr.pin != "000000" else "999999"}).status_code == 401
            r_login = remote_client.post("/api/auth/login", json={"pin": runtime.auth_mgr.pin})
            assert r_login.status_code == 200
            assert remote_client.get("/api/snapshot").status_code == 200
        finally:
            runtime.audit_store = orig_store


def test_frontend_phase1_fixes_present():
    root = Path(__file__).resolve().parent.parent
    js_parts = [(root / "static" / "app.js").read_text(encoding="utf-8")]
    js_dir = root / "static" / "js"
    if js_dir.is_dir():
        for p in sorted(js_dir.glob("*.js")):
            js_parts.append(p.read_text(encoding="utf-8"))
    app_js = "\n".join(js_parts)
    style_css = (root / "static" / "style.css").read_text(encoding="utf-8")

    assert ".replace(/'/g, '&#39;')" in app_js
    assert "Number.isFinite(n) ? n : 15.0" in app_js
    assert not re.search(r"\bconfirm\(", app_js)
    assert "lbl: '/'" in app_js
    assert "'9', '0'" in app_js
    assert "editPortNotesByIdx" in app_js
    assert "selectPrinterByIdx" in app_js
    assert ".v-amber" in style_css
