import asyncio
import base64
import re
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app.audit import AuditStore, evaluate_baseline_diff
from app.burnin import BurnInMonitor
from app.deps import get_runtime
from app.main import app, runtime
from app.models import (
    GoldenBaseline,
    L3Connectivity,
    LinkTelemetry,
    PoeTelemetry,
    SwitchNeighbor,
    TesterSnapshot,
    VlanAndNacTelemetry,
)
from app.service_discovery import (
    IPERF_MDNS_TYPE,
    build_mdns_query,
    build_mdns_service_announcement,
    classify_service_category,
    decode_dns_name,
    parse_avahi_browse_output,
    parse_mdns_packet,
    parse_ssdp_response,
)

BASE_DIR = Path(__file__).resolve().parent.parent


# ============================================================
# PRIORITY 3: CLEAN ARCHITECTURE, MASTER-DETAIL & DELEGATION
# ============================================================


def test_priority3_no_circular_router_imports_and_di_override():
    router_dir = BASE_DIR / "app" / "routers"
    for rp in sorted(router_dir.glob("*.py")):
        src = rp.read_text(encoding="utf-8")
        assert "from .. import main" not in src, f"Circular import remains in {rp.name}"
        assert "import app.main" not in src, f"Circular import remains in {rp.name}"

    # Verify FastAPI Depends(get_runtime) can actually be overridden cleanly
    fake_called = {"n": 0}

    class _FakeRt:
        def __init__(self):
            self.demo_mode = True
            self.demo_scenario = "healthy_1g"
            self.service_mgr = runtime.service_mgr
            self.auth_mgr = runtime.auth_mgr

    fake_rt = _FakeRt()

    def _override():
        fake_called["n"] += 1
        return fake_rt

    app.dependency_overrides[get_runtime] = _override
    try:
        with TestClient(app) as client:
            res = client.get("/api/services")
            assert res.status_code == 200
            assert fake_called["n"] >= 1
    finally:
        app.dependency_overrides.pop(get_runtime, None)


def test_priority3_master_detail_and_data_action_delegation():
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    css = (BASE_DIR / "static" / "style.css").read_text(encoding="utf-8")
    app_js = (BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")

    # Master-detail containers on SCAN & RECON
    for marker in (
        'id="scan-detail-pane"',
        'id="recon-detail-pane"',
        'class="master-detail-split"',
        'id="scantab-services"',
        'id="dtab-burnin"',
        'id="btn-set-golden"',
        'id="mobile-companion-bar"',
    ):
        assert marker in html

    assert ".master-detail-split {" in css
    assert "body.app-mode .info-card.master-detail-pane" in css

    # Delegated data-action coverage & registry integrity
    all_markup = html + "\n" + "\n".join(
        p.read_text(encoding="utf-8") for p in (BASE_DIR / "static" / "js").glob("*.js")
    )
    used_actions = set(re.findall(r'data-action="([A-Za-z0-9_]+)"', all_markup))
    assert len(re.findall(r'data-action="', html)) >= 300
    assert len(re.findall(r'onclick="', html)) == 0

    m = re.search(r"const ACTIONS = Object\.assign\(Object\.create\(null\),\s*\{(.+?)\}\);", app_js, re.S)
    assert m is not None
    registered = set(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*,?\s*$", m.group(1), re.M))
    missing = used_actions - registered
    assert not missing, f"Unregistered data-action handlers: {missing}"


# ============================================================
# FEATURE 1: GOLDEN PORT BASELINE DIFF
# ============================================================


def test_golden_port_baseline_diff_evaluates_all_fields():
    baseline = GoldenBaseline(
        saved_at="2026-01-01 10:00:00 UTC",
        source_label="W-01",
        switch_name="IDF2-SW03",
        switch_ip="172.24.10.2",
        speed_mbps=1000,
        duplex="Full",
        poe_enabled=True,
        poe_standard="802.3at PoE+",
        poe_min_watts=30.0,
        native_vlan=10,
        voice_vlan=110,
        tagged_vlans=[10, 20, 110],
        gateway_ip="172.24.10.1",
        dns_server="172.24.10.5",
    )

    # Matching drop -> MATCH, 0 drifts
    snap_ok = TesterSnapshot(
        timestamp="10:00:00",
        link=LinkTelemetry(carrier_up=True, speed_mbps=1000, duplex="Full"),
        poe=PoeTelemetry(supported=True, enabled=True, standard="802.3at PoE+", allocated_watts=30.0),
        switch=SwitchNeighbor(detected=True, switch_name="IDF2-SW03", mgmt_ip="172.24.10.2", port_id="1/12"),
        vlan=VlanAndNacTelemetry(native_vlan=10, voice_vlan=110, tagged_vlans=[10, 20, 110]),
        l3=L3Connectivity(gateway_ip="172.24.10.1", dns_server="172.24.10.5"),
        blink={},
        stress={},
    )
    diff_ok = evaluate_baseline_diff(snap_ok, baseline)
    assert diff_ok.active is True
    assert diff_ok.status == "MATCH"
    assert diff_ok.drift_count == 0

    # Drifted drop across all 8 criteria
    snap_bad = TesterSnapshot(
        timestamp="10:01:00",
        link=LinkTelemetry(carrier_up=True, speed_mbps=100, duplex="Full"),
        poe=PoeTelemetry(supported=True, enabled=True, standard="802.3af PoE", allocated_watts=15.4),
        switch=SwitchNeighbor(detected=True, switch_name="IDF1-SW01", mgmt_ip="172.24.10.9", port_id="1/4"),
        vlan=VlanAndNacTelemetry(native_vlan=40, voice_vlan=140, tagged_vlans=[40]),
        l3=L3Connectivity(gateway_ip="172.24.40.1", dns_server="1.1.1.1"),
        blink={},
        stress={},
    )
    diff_bad = evaluate_baseline_diff(snap_bad, baseline)
    assert diff_bad.status == "DRIFT"
    fields = {d.field for d in diff_bad.drifts}
    assert fields == {"native_vlan", "tagged_vlans", "voice_vlan", "poe", "speed", "switch", "gateway", "dns"}

    # Missing PoE completely -> FAIL
    snap_no_poe = snap_ok.model_copy(deep=True)
    snap_no_poe.poe = PoeTelemetry(supported=False, enabled=False)
    diff_nopoe = evaluate_baseline_diff(snap_no_poe, baseline)
    assert diff_nopoe.status == "DRIFT"
    assert any(d.field == "poe" and d.severity == "FAIL" for d in diff_nopoe.drifts)

    # Link down -> NO_LINK
    snap_down = snap_ok.model_copy(deep=True)
    snap_down.link.carrier_up = False
    diff_down = evaluate_baseline_diff(snap_down, baseline)
    assert diff_down.status == "NO_LINK"


def test_golden_port_api_lifecycle_and_exports(tmp_path: Path):
    orig_store = runtime.audit_store
    runtime.audit_store = AuditStore(db_path=tmp_path / "golden_api.db")
    try:
        with TestClient(app) as client:
            # Unpatched link -> cannot capture golden port
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "unpatched_dead"})
            r_err = client.post("/api/audit/baseline/capture", json={})
            assert r_err.status_code == 400

            # Healthy 1G PoE+ port -> save drop W-01 and set Golden Port
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})
            r_cap = client.post("/api/audit/baseline/capture", json={"label": "W-01 Gold"})
            assert r_cap.status_code == 200
            snap = r_cap.json()
            assert snap["audit"]["baseline"]["source_label"] == "W-01 Gold"
            assert snap["baseline_diff"]["status"] == "MATCH"

            # Switch to fault scenario (100M, PoE af instead of PoE+, different VLAN) -> DRIFT!
            r_fault = client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "pair_fault_100m"})
            assert r_fault.status_code == 200
            fsnap = r_fault.json()
            assert fsnap["baseline_diff"]["active"] is True
            assert fsnap["baseline_diff"]["status"] == "DRIFT"
            assert fsnap["baseline_diff"]["drift_count"] >= 2

            # Saving drifted port persists baseline_drift into DB, CSV, and JSON
            r_save = client.post("/api/audit/save", json={"notes": "Drifted jack"})
            assert r_save.status_code == 200
            saved = r_save.json()
            assert saved["baseline_drift"] and saved["baseline_drift"] != "MATCH"

            r_csv = client.get("/api/audit/report.csv")
            assert r_csv.status_code == 200
            assert "Baseline Drift" in r_csv.text

            r_json = client.get("/api/audit/report.json")
            assert r_json.status_code == 200
            assert r_json.json()["baseline"]["source_label"] == "W-01 Gold"

            # Promote saved port by ID -> succeeds; non-existent ID -> 404
            r_prom = client.post("/api/audit/baseline/capture", json={"port_id": saved["id"]})
            assert r_prom.status_code == 200
            assert client.post("/api/audit/baseline/capture", json={"port_id": 99999}).status_code == 404

            # Clear baseline
            r_clr = client.delete("/api/audit/baseline")
            assert r_clr.status_code == 200
            assert r_clr.json()["audit"]["baseline"] is None
            assert r_clr.json()["baseline_diff"]["active"] is False
    finally:
        runtime.audit_store = orig_store


# ============================================================
# FEATURE 2: BURN-IN / INTERMITTENT FAULT MONITOR
# ============================================================


def test_burnin_monitor_fault_detection_markers_and_csv_sanitization(tmp_path: Path):
    csv_file = tmp_path / "burnin_test.csv"
    mon = BurnInMonitor(csv_path=csv_file)
    mon.state.iface = "eth0"
    mon.state.target = "192.0.2.1"
    mon.state.running = True
    mon._duration_sec = 900

    # Tick 1-3: clean baseline
    mon.record_tick(True, 1000, 10, 1.2, elapsed_s=0)
    mon.record_tick(True, 1000, 10, 1.4, elapsed_s=2)
    mon.record_tick(True, 1000, 10, 1.1, elapsed_s=4)

    # Tick 4: latency spike + CRC +2
    mon.record_tick(True, 1000, 12, 85.0, elapsed_s=6)
    # Tick 5: ping timeout while carrier up
    mon.record_tick(True, 1000, 12, None, elapsed_s=8)
    # Tick 6: link flap down
    mon.record_tick(False, None, 12, None, elapsed_s=10)
    # Tick 7: link restored at 100M downshift
    mon.record_tick(True, 100, 12, 2.0, elapsed_s=12)

    # Add manual marker with CSV formula payload
    ev = mon.add_marker("=SUM(A1:A2) wiggled patch cord")
    assert ev.kind == "MARKER"

    snap = mon.stop(notify=False)
    assert snap.link_flaps == 1
    assert snap.crc_delta_total == 2
    assert snap.ping_lost == 2
    assert snap.verdict == "FAIL"

    kinds = [e.kind for e in snap.events]
    for expected_kind in ("CRC_SPIKE", "JITTER_SPIKE", "PING_LOSS", "LINK_DOWN", "LINK_UP", "SPEED_CHANGE", "MARKER", "STOP"):
        assert expected_kind in kinds

    csv_out = mon.export_csv()
    assert "row_type,timestamp_utc" in csv_out
    assert "SAMPLE" in csv_out
    assert "EVENT" in csv_out
    assert "'=SUM(A1:A2) wiggled patch cord" in csv_out


def test_burnin_api_routes_and_edge_cases(tmp_path: Path):
    orig_csv = runtime.burnin._csv_path
    runtime.burnin._csv_path = tmp_path / "api_burnin.csv"
    try:
        with TestClient(app) as client:
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})

            # Duration clamped to 15..1440 min
            r_start = client.post("/api/diag/burnin/start", json={"duration_min": 5, "target": "gw", "interval_sec": 0.5})
            assert r_start.status_code == 200
            bi = r_start.json()["burnin"]
            assert bi["running"] is True
            assert bi["duration_min"] == 15

            # Empty marker rejected
            assert client.post("/api/diag/burnin/marker", json={"label": "   "}).status_code == 400

            # Valid marker accepted
            r_mk = client.post("/api/diag/burnin/marker", json={"label": "Moved patch cable"})
            assert r_mk.status_code == 200
            assert any(e["kind"] == "MARKER" and "Moved patch cable" in e["detail"] for e in r_mk.json()["burnin"]["events"])

            # CSV export works
            r_csv = client.get("/api/diag/burnin/export.csv")
            assert r_csv.status_code == 200
            assert "text/csv" in r_csv.headers["content-type"]
            assert "Moved patch cable" in r_csv.text

            # Stop burn-in
            r_stop = client.post("/api/diag/burnin/stop")
            assert r_stop.status_code == 200
            assert r_stop.json()["burnin"]["running"] is False
    finally:
        runtime.burnin.stop(notify=False, record_stop=False)
        runtime.burnin._csv_path = orig_csv


# ============================================================
# FEATURE 3 & 5: mDNS/SSDP SERVICE BROWSER & iPERF3 AUTO-DISCOVERY
# ============================================================


def test_mdns_wire_roundtrip_cyclic_pointer_and_ssdp_parsing():
    # Round-trip mDNS announcement packet
    pkt = build_mdns_service_announcement(
        instance_name="JackTrace-Pocket3",
        service_type=IPERF_MDNS_TYPE,
        host_fqdn="jacktrace-pocket3.local",
        ipv4="192.0.2.22",
        port=5201,
        txt_items=["app=jacktrace", "speed=2500M"],
        ttl=120,
    )
    parsed = parse_mdns_packet(pkt)
    assert parsed["is_response"] is True
    assert any(st == IPERF_MDNS_TYPE and "JackTrace-Pocket3" in inst for st, inst in parsed["ptrs"])
    srv_key = f"jacktrace-pocket3.{IPERF_MDNS_TYPE}".lower()
    assert srv_key in parsed["srvs"]
    assert parsed["srvs"][srv_key][1] == 5201
    assert parsed["addrs"]["jacktrace-pocket3.local"] == "192.0.2.22"
    assert "app=jacktrace" in parsed["txts"][srv_key]

    # Query packet parses questions cleanly
    qpkt = build_mdns_query([IPERF_MDNS_TYPE])
    qparsed = parse_mdns_packet(qpkt)
    assert qparsed["is_response"] is False
    assert qparsed["questions"][0][0] == IPERF_MDNS_TYPE

    # Cyclic DNS pointer must not infinite-loop
    cyclic_pkt = b"\x00" * 12 + b"\xc0\x0c"
    name, _off = decode_dns_name(cyclic_pkt, 12)
    assert name == ""

    # SSDP response parsing
    ssdp_raw = (
        "HTTP/1.1 200 OK\r\n"
        "LOCATION: http://192.0.2.31:8200/rootDesc.xml\r\n"
        "SERVER: Linux/5.15 UPnP/1.1 QNAP-MediaServer/2.0\r\n"
        "ST: urn:schemas-upnp-org:device:MediaServer:1\r\n"
        "USN: uuid:1234-5678::urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n"
    )
    svc = parse_ssdp_response(ssdp_raw, sender_ip="192.0.2.31")
    assert svc is not None
    assert svc.protocol == "SSDP"
    assert svc.ip == "192.0.2.31"
    assert svc.port == 8200
    assert svc.category == "nas"
    assert parse_ssdp_response("GARBAGE", sender_ip="192.0.2.1") is None

    # Avahi browse parser
    avahi_txt = (
        "=;eth0;IPv4;JackTrace-Pi4;_iperf3._tcp;local;jacktrace-pi4.local;192.0.2.10;5201;\"app=jacktrace\" \"speed=1000M\"\n"
        "=;eth0;IPv6;IgnoredV6;_iperf3._tcp;local;jacktrace-pi4.local;fe80::1;5201;\n"
    )
    av_svcs = parse_avahi_browse_output(avahi_txt)
    assert len(av_svcs) == 1
    assert av_svcs[0].is_jacktrace is True
    assert av_svcs[0].category == "iperf3"
    assert av_svcs[0].ip == "192.0.2.10"

    # Category classifier
    assert classify_service_category("_ipp._tcp.local", "HP LaserJet") == "printer"
    assert classify_service_category("_onvif._tcp.local", "Lobby Cam") == "camera"
    assert classify_service_category("_airplay._tcp.local", "Boardroom TV") == "cast"
    assert classify_service_category("_iperf3._tcp.local", "JackTrace-Pi4") == "iperf3"


def test_services_and_iperf_autodiscovery_api():
    with TestClient(app) as client:
        client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})

        r_scan = client.post("/api/services/scan")
        assert r_scan.status_code == 200
        svcs = r_scan.json()["services"]
        assert svcs["total_count"] >= 5
        assert svcs["iperf_count"] >= 1
        cats = {s["category"] for s in svcs["services"]}
        assert {"iperf3", "printer", "camera", "nas", "cast"}.issubset(cats)

        r_disc = client.post("/api/diag/iperf/discover")
        assert r_disc.status_code == 200
        peers = r_disc.json()["diagnostics"]["iperf"]["discovered_servers"]
        assert any(p["is_jacktrace"] and p["port"] == 5201 for p in peers)

        # Toggle local iperf3 server on -> advertises via mDNS
        r_on = client.post("/api/diag/iperf/server", json={"enable": True, "advertise_mdns": True})
        assert r_on.status_code == 200
        ipf_on = r_on.json()["diagnostics"]["iperf"]
        assert ipf_on["server_running"] is True
        assert ipf_on["mdns_advertising"] is True
        assert ipf_on["mdns_service_name"].startswith("JackTrace-")

        # Toggle off -> stops mDNS advertising
        r_off = client.post("/api/diag/iperf/server", json={"enable": False})
        assert r_off.status_code == 200
        ipf_off = r_off.json()["diagnostics"]["iperf"]
        assert ipf_off["server_running"] is False
        assert ipf_off["mdns_advertising"] is False


# ============================================================
# FEATURE 4: RESPONSIVE PHONE COMPANION UI & PORTAL TOKEN AUTH
# ============================================================


def test_mobile_companion_route_qr_and_portal_token_auth(tmp_path: Path):
    orig_store = runtime.audit_store
    runtime.audit_store = AuditStore(db_path=tmp_path / "mobile_api.db")
    try:
        with TestClient(app) as client:
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})

            # Mobile companion HTML page loads cleanly
            r_html = client.get("/mobile")
            assert r_html.status_code == 200
            assert "JackTrace — Field Companion" in r_html.text
            assert "/static/mobile.css" in r_html.text
            assert "/static/mobile.js" in r_html.text

            # Audit portal companion_url points to /mobile?token=...
            snap = client.get("/api/snapshot").json()
            comp_url = snap["audit"]["companion_url"]
            assert "/mobile?token=" in comp_url
            assert snap["audit"]["qr_svg_data_uri"].startswith("data:image/svg+xml;base64,")

            # Summary endpoint works locally
            r_sum = client.get("/api/mobile/summary")
            assert r_sum.status_code == 200
            body = r_sum.json()
            assert "audit" in body and "link" in body and "baseline_diff" in body and "burnin" in body

        # Remote phone client auth test:
        # 1) Without token -> 401 on /api/mobile/summary
        # 2) With valid QR portal token -> 200 on /api/mobile/summary (read-only)
        # 3) With valid QR portal token -> still 401 on mutating /api/audit/save
        with TestClient(app, client=("198.51.100.42", 54321)) as remote_client:
            assert remote_client.get("/api/mobile/summary").status_code == 401
            tok = runtime.auth_mgr.portal_token
            r_ok = remote_client.get(f"/api/mobile/summary?token={tok}")
            assert r_ok.status_code == 200
            assert remote_client.post(f"/api/audit/save?token={tok}", json={}).status_code == 401
    finally:
        runtime.audit_store = orig_store


# ============================================================
# REGRESSION TESTS FOR REVIEW-FOUND BUGS
# ============================================================


def test_live_udp_mdns_advertiser_discovered_by_browser_and_no_loopback():
    import time
    from app.service_discovery import IperfMdnsAdvertiser, browse_mdns_sync

    # Announcement must never embed 127.0.0.1 in an A record
    pkt_lo = build_mdns_service_announcement(
        instance_name="JackTrace-NoIP",
        service_type=IPERF_MDNS_TYPE,
        host_fqdn="noip.local",
        ipv4="127.0.0.1",
        port=5201,
        txt_items=["app=jacktrace"],
    )
    parsed_lo = parse_mdns_packet(pkt_lo)
    assert "noip.local" not in parsed_lo["addrs"]
    # Meta-query PTR (_services._dns-sd._udp.local -> _iperf3._tcp.local) included on live announce
    assert ("_services._dns-sd._udp.local", IPERF_MDNS_TYPE) in parsed_lo["ptrs"]

    # Real UDP round-trip: IperfMdnsAdvertiser <-> browse_mdns_sync
    adv = IperfMdnsAdvertiser()
    try:
        adv.start(
            hostname="jt-peer-test",
            bind_ip="192.0.2.55",
            port=5201,
            iface="eth0",
            speed_mbps=2500,
            demo_mode=False,
        )
        time.sleep(0.2)
        assert adv._thread is not None and adv._thread.is_alive()
        found = browse_mdns_sync([IPERF_MDNS_TYPE], timeout_sec=1.0)
        match = [s for s in found if s.name == "JackTrace-jt-peer-test"]
        assert match, f"Live UDP browser failed to discover live advertiser; got {found}"
        assert match[0].ip == "192.0.2.55"
        assert match[0].port == 5201
        assert match[0].is_jacktrace is True
        assert match[0].category == "iperf3"

        # Dynamic bind_ip update while running
        adv.update_bind_ip("192.0.2.77")
        time.sleep(0.45)
        found2 = browse_mdns_sync([IPERF_MDNS_TYPE], timeout_sec=0.8)
        match2 = [s for s in found2 if s.name == "JackTrace-jt-peer-test"]
        assert match2 and match2[0].ip == "192.0.2.77"
    finally:
        adv.stop()


def test_golden_port_dns_preserved_no_link_rejected_trunk_drift_and_pdf(tmp_path: Path):
    orig_store = runtime.audit_store
    runtime.audit_store = AuditStore(db_path=tmp_path / "golden_reg.db")
    try:
        # Access-port baseline (empty tagged_vlans) must flag accidental trunk port
        acc_base = GoldenBaseline(
            saved_at="2026-01-01 00:00:00 UTC",
            source_label="W-01",
            native_vlan=10,
            tagged_vlans=[],
            speed_mbps=1000,
        )
        trunk_snap = TesterSnapshot(
            timestamp="10:00:00",
            link=LinkTelemetry(carrier_up=True, speed_mbps=1000, duplex="Full"),
            poe=PoeTelemetry(),
            switch=SwitchNeighbor(),
            vlan=VlanAndNacTelemetry(native_vlan=10, tagged_vlans=[20, 30]),
            l3=L3Connectivity(),
            blink={},
            stress={},
        )
        diff_trunk = evaluate_baseline_diff(trunk_snap, acc_base)
        assert diff_trunk.status == "DRIFT"
        assert any(d.field == "tagged_vlans" and "extra 20,30" in d.message for d in diff_trunk.drifts)

        with TestClient(app) as client:
            # Save a NO LINK drop and verify promoting it to Golden Port returns 400
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "unpatched_dead"})
            r_dead_save = client.post("/api/audit/save", json={"notes": "Dead jack"})
            assert r_dead_save.status_code == 200
            dead_id = r_dead_save.json()["id"]
            assert client.post("/api/audit/baseline/capture", json={"port_id": dead_id}).status_code == 400

            # Save a healthy drop, promote it, and confirm dns_server is preserved
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})
            r_ok_save = client.post("/api/audit/save", json={"notes": "Good jack"})
            assert r_ok_save.status_code == 200
            ok_rec = r_ok_save.json()
            assert ok_rec["dns_server"] and ok_rec["dns_server"] != "—"

            r_prom = client.post("/api/audit/baseline/capture", json={"port_id": ok_rec["id"]})
            assert r_prom.status_code == 200
            assert r_prom.json()["audit"]["baseline"]["dns_server"] == ok_rec["dns_server"]

            # Save a drifted drop and verify PDF generates cleanly with baseline content
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "pair_fault_100m"})
            client.post("/api/audit/save", json={"notes": "Drifted"})
            r_pdf = client.get("/api/audit/report.pdf")
            assert r_pdf.status_code == 200
            assert r_pdf.content.startswith(b"%PDF")
    finally:
        runtime.audit_store = orig_store


def test_burnin_dead_link_downshift_verdicts_and_mode_switch_stop(tmp_path: Path):
    # 1. Dead link entire run with no ping target -> must FAIL (not PASS)
    mon_dead = BurnInMonitor(csv_path=tmp_path / "bi_dead.csv")
    mon_dead.state.iface = "eth0"
    mon_dead.state.target = "—"
    mon_dead.state.running = True
    mon_dead.record_tick(False, None, 0, None, elapsed_s=0)
    mon_dead.record_tick(False, None, 0, None, elapsed_s=2)
    assert mon_dead.stop(notify=False).verdict == "FAIL"

    # 2. Speed downshift without carrier drop -> must FAIL (not PASS)
    mon_spd = BurnInMonitor(csv_path=tmp_path / "bi_spd.csv")
    mon_spd.state.iface = "eth0"
    mon_spd.state.target = "192.0.2.1"
    mon_spd.state.running = True
    mon_spd.record_tick(True, 1000, 0, 1.0, elapsed_s=0)
    mon_spd.record_tick(True, 100, 0, 1.1, elapsed_s=2)
    assert mon_spd.stop(notify=False).verdict == "FAIL"

    # 3. Switching mode via POST /api/mode stops running Burn-In
    orig_csv = runtime.burnin._csv_path
    runtime.burnin._csv_path = tmp_path / "bi_mode.csv"
    try:
        with TestClient(app) as client:
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})
            r_st = client.post("/api/diag/burnin/start", json={"duration_min": 15, "target": "gw"})
            assert r_st.json()["burnin"]["running"] is True
            r_sw = client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "pair_fault_100m"})
            assert r_sw.status_code == 200
            assert r_sw.json()["burnin"]["running"] is False
    finally:
        runtime.burnin.stop(notify=False, record_stop=False)
        runtime.burnin._csv_path = orig_csv


def test_deps_get_runtime_honors_monkeypatch_and_sunlight_css_integrity(monkeypatch):
    import app.main as main_mod

    sentinel = SimpleNamespace(
        demo_mode=True,
        demo_scenario="healthy_1g",
        service_mgr=runtime.service_mgr,
        auth_mgr=runtime.auth_mgr,
    )
    monkeypatch.setattr(main_mod, "runtime", sentinel)
    assert get_runtime() is sentinel

    # Ensure Sunlight Mode CSS overrides exist & services renderer has no hardcoded light text
    views_diag = (BASE_DIR / "static" / "js" / "views_diag.js").read_text(encoding="utf-8")
    css = (BASE_DIR / "static" / "style.css").read_text(encoding="utf-8")
    assert 'color:#f4f4f5' not in views_diag
    assert 'color:#d4d4d8' not in views_diag
    for selector in (
        "body.sunlight-mode #burnin-canvas",
        "body.sunlight-mode .golden-pill",
        "body.sunlight-mode .svc-cat-badge.cat-printer",
        "body.sunlight-mode .svc-cat-badge.cat-camera",
        "body.sunlight-mode .svc-cat-badge.cat-nas",
        "body.sunlight-mode .svc-cat-badge.cat-cast",
    ):
        assert selector in css, f"Missing Sunlight contrast rule: {selector}"


def test_dual_homed_jacktrace_mdns_prefers_txt_wired_ip():
    from app.service_discovery import (
        IperfMdnsAdvertiser,
        _build_services_from_mdns_cache,
        _merge_services,
        parse_avahi_browse_output,
    )

    # 1. Pure-Python mDNS cache: Wi-Fi A record arrived last, but JackTrace TXT advertises wired IP
    ptrs = [(IPERF_MDNS_TYPE, f"JackTrace-Pocket3.{IPERF_MDNS_TYPE}")]
    inst_key = f"jacktrace-pocket3.{IPERF_MDNS_TYPE}"
    srvs = {inst_key: ("pocket3.local", 5201, f"JackTrace-Pocket3.{IPERF_MDNS_TYPE}")}
    txts = {inst_key: ["app=jacktrace", "iface=enp1s0", "speed=2500M", "ip=192.0.2.11"]}
    addrs = {"pocket3.local": "192.0.2.99"}  # Wi-Fi A-record arrived second

    svcs = _build_services_from_mdns_cache(ptrs, srvs, txts, addrs)
    assert len(svcs) == 1
    assert svcs[0].ip == "192.0.2.11"
    assert svcs[0].is_jacktrace is True

    # Non-JackTrace service still uses A record (ignores any random TXT ip= unless JackTrace)
    ptrs2 = [("_ipp._tcp.local", "OfficePrinter._ipp._tcp.local")]
    srvs2 = {"officeprinter._ipp._tcp.local": ("printer.local", 631, "OfficePrinter._ipp._tcp.local")}
    txts2 = {"officeprinter._ipp._tcp.local": ["ip=198.51.100.9"]}
    addrs2 = {"printer.local": "192.0.2.50"}
    svcs2 = _build_services_from_mdns_cache(ptrs2, srvs2, txts2, addrs2)
    assert svcs2[0].ip == "192.0.2.50"

    # 2. Avahi dual-homed output (both enp1s0 and wlo1 resolved) collapses to wired IP
    avahi_out = (
        '=;enp1s0;IPv4;JackTrace-Pocket3;_iperf3._tcp;local;pocket3.local;192.0.2.11;5201;'
        '"app=jacktrace" "iface=enp1s0" "speed=2500M" "ip=192.0.2.11"\n'
        '=;wlo1;IPv4;JackTrace-Pocket3;_iperf3._tcp;local;pocket3.local;192.0.2.99;5201;'
        '"app=jacktrace" "iface=enp1s0" "speed=2500M" "ip=192.0.2.11"\n'
    )
    av_svcs = _merge_services([], parse_avahi_browse_output(avahi_out))
    assert len(av_svcs) == 1
    assert av_svcs[0].ip == "192.0.2.11"

    # 3. IperfMdnsAdvertiser embeds ip= in TXT and updates it dynamically (rejecting loopback)
    adv = IperfMdnsAdvertiser()
    adv.start("unit-a", "192.0.2.21", port=5201, iface="enp1s0", speed_mbps=2500, demo_mode=True)
    assert "ip=192.0.2.21" in adv._txt
    adv.update_bind_ip("127.0.0.1")
    assert "ip=192.0.2.21" in adv._txt
    adv.update_bind_ip("192.0.2.22")
    assert "ip=192.0.2.22" in adv._txt
    assert "ip=192.0.2.21" not in adv._txt
    adv.stop()


def test_iperf_self_exclusion_source_bind_custom_port_and_nic_switch_burnin(tmp_path: Path, monkeypatch):
    from app.diagnostics import DiagnosticsManager
    from app.models import DiscoveredService

    # 1. Local active iPerf3 server must NOT appear in its own client peer list
    dm = DiagnosticsManager(settings_path=tmp_path / "diag_self.json")
    dm.toggle_iperf_server(True, "192.0.2.10", demo_mode=True, hostname="unit-a", iface="eth0", speed_mbps=1000)
    peers_raw = [
        DiscoveredService(
            name="JackTrace-unit-a",
            service_type=IPERF_MDNS_TYPE,
            protocol="mDNS",
            category="iperf3",
            host="unit-a.local",
            ip="192.0.2.10",
            port=5201,
            txt=["app=jacktrace", "ip=192.0.2.10"],
            is_jacktrace=True,
        ),
        DiscoveredService(
            name="JackTrace-unit-b",
            service_type=IPERF_MDNS_TYPE,
            protocol="mDNS",
            category="iperf3",
            host="unit-b.local",
            ip="192.0.2.20",
            port=5202,
            txt=["app=jacktrace", "ip=192.0.2.20"],
            is_jacktrace=True,
        ),
    ]
    snap_d = dm.snapshot(bind_ip="192.0.2.10", discovered_iperf=peers_raw, iface="eth0", speed_mbps=1000)
    assert [p.name for p in snap_d.iperf.discovered_servers] == ["JackTrace-unit-b"]

    # 2. Wired source binding helper: bind only when target IPv4 is on wired subnet
    assert DiagnosticsManager._should_bind_iperf_source("192.0.2.20", "192.0.2.10", "192.0.2.10/24") is True
    assert DiagnosticsManager._should_bind_iperf_source("198.51.100.5", "192.0.2.10", "192.0.2.10/24") is False
    assert DiagnosticsManager._should_bind_iperf_source("iperf.example.com", "192.0.2.10", "192.0.2.10/24") is False

    # 3. Custom port passed through POST /api/diag/iperf/client
    with TestClient(app) as client:
        client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})
        r_cli = client.post("/api/diag/iperf/client", json={"target": "192.0.2.20", "duration_sec": 3, "port": 5202})
        assert r_cli.status_code == 200
        assert r_cli.json()["diagnostics"]["iperf"]["target"] == "192.0.2.20:5202"

    # 4. Switching test NIC via POST /api/nics/select stops active Burn-In
    orig_csv = runtime.burnin._csv_path
    orig_iface = runtime.iface
    runtime.burnin._csv_path = tmp_path / "nic_switch_bi.csv"
    try:
        with TestClient(app) as client:
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})
            r_bi = client.post("/api/diag/burnin/start", json={"duration_min": 15, "target": "gw"})
            assert r_bi.json()["burnin"]["running"] is True
            alt_if = "eth1" if runtime.iface != "eth1" else "eth0"
            r_nic = client.post("/api/nics/select", json={"iface": alt_if})
            assert r_nic.status_code == 200
            assert r_nic.json()["burnin"]["running"] is False
    finally:
        runtime.burnin.stop(notify=False, record_stop=False)
        runtime.burnin._csv_path = orig_csv
        runtime.iface = orig_iface
        runtime.blinker.iface = orig_iface


def test_frontend_burnin_canvas_kiosk_portal_and_inspect_race_guards():
    views_diag = (BASE_DIR / "static" / "js" / "views_diag.js").read_text(encoding="utf-8")
    views_audit = (BASE_DIR / "static" / "js" / "views_audit_sys.js").read_text(encoding="utf-8")
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")

    # Burn-in canvas must NOT call nested beginPath() inside the RTT polyline loop
    m_bi = re.search(r"export function renderBurnInCanvas\(bi\)\s*\{(.+?)\n\}", views_diag, re.S)
    assert m_bi is not None
    bi_body = m_bi.group(1)
    assert "Pass 1:" in bi_body and "Pass 2:" in bi_body
    # Ensure ctx.save() hack is gone
    assert "ctx.save()" not in bi_body

    # Audit portal link must stay inside kiosk via openAuditPortalLink
    assert 'id="audit-pdf-link" href="/mobile" data-action="openAuditPortalLink" data-prevent="1"' in html
    assert "export function openAuditPortalLink()" in views_audit
    assert "document.body.classList.contains('kiosk-mode')" in views_audit

    # Host inspector must guard against out-of-order responses
    assert "_hostInspectSeq" in views_diag
