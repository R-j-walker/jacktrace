import asyncio
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app import probes as probes_mod
from app import routers as _routers_pkg  # noqa: F401
from app import snmp_client as snmp_mod
from app.audit import AuditStore
from app.auth import LanAuthManager
from app.main import TesterRuntime as _RuntimeCls, app
from app.snmp_client import SnmpSwitchManager
from app.system_ctrl import _redact_log_text, _redact_secrets

BASE_DIR = Path(__file__).resolve().parent.parent


def _fake_req(host="192.0.2.50", port=54321, headers=None, cookies=None, query=None):
    return SimpleNamespace(
        client=SimpleNamespace(host=host, port=port),
        headers=headers or {},
        cookies=cookies or {},
        query_params=query or {},
    )


def test_auth_header_query_and_ws_pin_rate_limiting():
    mgr = LanAuthManager()
    mgr.pin = "654321"
    mgr.allow_unauth_lan = False

    # Exhaust failure quota using X-JackTrace-Pin guesses
    for i in range(10):
        bad = _fake_req(headers={"X-JackTrace-Pin": f"{i:06d}"})
        assert mgr.is_request_authorized(bad) is False

    # 11th attempt must fail even with the valid PIN in header, and ?pin= query auth is rejected
    valid_hdr = _fake_req(headers={"X-JackTrace-Pin": "654321"})
    valid_qry = _fake_req(query={"pin": "654321"})
    valid_ws = _fake_req(query={"pin": "654321"})
    assert mgr.is_request_authorized(valid_hdr) is False
    assert mgr.is_request_authorized(valid_qry) is False
    assert mgr.is_ws_authorized(valid_ws) is False

    # Even on a fresh IP, ?pin= query parameter authentication is no longer accepted
    fresh_qry = _fake_req(host="192.0.2.77", query={"pin": "654321"})
    fresh_ws = _fake_req(host="192.0.2.77", query={"pin": "654321"})
    assert mgr.is_request_authorized(fresh_qry) is False
    assert mgr.is_ws_authorized(fresh_ws) is False
    # Header auth on a fresh IP succeeds
    assert mgr.is_request_authorized(_fake_req(host="192.0.2.77", headers={"X-JackTrace-Pin": "654321"})) is True


def test_auth_forwarded_loopback_detection(monkeypatch):
    mgr = LanAuthManager()
    mgr.pin = "112233"
    mgr.allow_unauth_lan = False

    # Direct kiosk on loopback (no forwarding headers, matching port or testclient host)
    assert mgr.is_request_authorized(_fake_req(host="127.0.0.1", headers={"host": "127.0.0.1:8080"})) is True
    assert mgr.is_request_authorized(_fake_req(host="testclient", headers={"host": "testserver"})) is True

    # Reverse proxy / Tailcat forward headers on loopback must NOT bypass PIN
    proxied = _fake_req(host="127.0.0.1", headers={"host": "127.0.0.1:8080", "x-forwarded-for": "100.64.0.5"})
    assert mgr.is_trusted_local(proxied) is False
    assert mgr.is_request_authorized(proxied) is False

    # Mismatched forwarded port on Host header (e.g. tailcat forward 18080:8080) must require auth
    fwd_port = _fake_req(host="127.0.0.1", headers={"host": "127.0.0.1:18080"})
    assert mgr.is_forwarded_loopback(fwd_port, web_port=8080) is True
    assert mgr.is_request_authorized(fwd_port) is False

    # Tailcat PID socket ownership check blocks raw loopback tunnel even with Host: 127.0.0.1:8080
    monkeypatch.setattr("app.auth._is_tailcat_loopback_peer", lambda pid, cport, wport: pid == 4242 and cport == 44123)
    tunneled = _fake_req(host="127.0.0.1", port=44123, headers={"host": "127.0.0.1:8080"})
    assert mgr.is_trusted_local(tunneled, tailcat_pid=4242, web_port=8080) is False
    assert mgr.is_request_authorized(tunneled, tailcat_pid=4242, web_port=8080) is False


def test_diag_zip_secret_and_log_redaction():
    sample_snap = {
        "audit": {
            "companion_url": "http://192.0.2.10:8080/mobile?token=PORTAL_SECRET_ABC",
            "pdf_url": "http://192.0.2.10:8080/api/audit/report.pdf?token=PORTAL_SECRET_ABC",
            "csv_url": "http://192.0.2.10:8080/api/audit/report.csv?token=PORTAL_SECRET_ABC",
        },
        "tailcat": {
            "running": True,
            "mode": "web_ui",
            "address": "tcDemoJackTraceWEBUIWireGuardKey9xQ2mK7vP4nR8s",
            "client_cmd": "tailcat forward tcDemoJackTraceWEBUIWireGuardKey9xQ2mK7vP4nR8s 18080:8080",
            "qr_svg_data_uri": "data:image/svg+xml;base64,AAAA",
        },
        "sync": {"webhook_token": "whsec_12345"},
    }
    redacted = _redact_secrets(sample_snap)
    assert "PORTAL_SECRET_ABC" not in redacted["audit"]["companion_url"]
    assert "PORTAL_SECRET_ABC" not in redacted["audit"]["pdf_url"]
    assert "PORTAL_SECRET_ABC" not in redacted["audit"]["csv_url"]
    assert redacted["tailcat"]["address"] == "***REDACTED***"
    assert redacted["tailcat"]["client_cmd"] == "***REDACTED***"
    assert redacted["tailcat"]["qr_svg_data_uri"] == "[omitted]"
    assert redacted["sync"]["webhook_token"] == "***REDACTED***"

    log_txt = (
        "GET /mobile?token=XYZ999&pin=123456 Bearer secret_tok "
        "server=tcomFwWCCcjS5nKNqAod9xQ2mK7vP4nR8s"
    )
    scrubbed = _redact_log_text(log_txt)
    assert "XYZ999" not in scrubbed
    assert "123456" not in scrubbed
    assert "secret_tok" not in scrubbed
    assert "tcomFwWCCcjS5nKNqAod9xQ2mK7vP4nR8s" not in scrubbed


def test_trigger_push_thread_safe_wakeup():
    async def _run():
        rt = _RuntimeCls()
        rt._loop = asyncio.get_running_loop()
        rt._push_event.clear()
        t = threading.Thread(target=rt.trigger_push, daemon=True)
        t.start()
        t.join(timeout=2.0)
        await asyncio.wait_for(rt._push_event.wait(), timeout=2.0)
        assert rt._push_event.is_set()

    asyncio.run(_run())


def test_probes_skip_systemd_resolved_loopback_and_fallback(monkeypatch, tmp_path):
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 127.0.0.53\nnameserver 192.0.2.53\n", encoding="utf-8")

    orig_exists = probes_mod.os.path.exists
    orig_open = open

    monkeypatch.setattr(probes_mod.os, "name", "posix")
    monkeypatch.setattr(probes_mod, "_run_cmd", lambda cmd, timeout=1.5: (1, ""))
    monkeypatch.setattr(
        probes_mod.os.path,
        "exists",
        lambda p: True if p == "/etc/resolv.conf" else orig_exists(p),
    )

    import builtins
    monkeypatch.setattr(
        builtins,
        "open",
        lambda p, *a, **k: orig_open(resolv, *a, **k) if p == "/etc/resolv.conf" else orig_open(p, *a, **k),
    )

    assert probes_mod._detect_iface_dns("eth0") == "192.0.2.53"

    # When only 127.0.0.53 is present, _detect_iface_dns returns "—" and _resolve_dns_via_iface sends to 1.1.1.1
    resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    assert probes_mod._detect_iface_dns("eth0") == "—"

    sent_targets = []

    class FakeSock:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def settimeout(self, _t):
            pass
        def sendto(self, _pkt, addr):
            sent_targets.append(addr[0])
        def recvfrom(self, _n):
            return b"fake", ("1.1.1.1", 53)

    monkeypatch.setattr(probes_mod.socket, "socket", lambda *a, **k: FakeSock())
    monkeypatch.setattr(probes_mod, "_bind_sock_to_iface", lambda _s, _i: True)
    monkeypatch.setattr(probes_mod, "_parse_dns_a_response", lambda _r, _t: "1.1.1.1")

    ms, ip = probes_mod._resolve_dns_via_iface("one.one.one.one", "127.0.0.53", "eth0", timeout=1.0)
    assert ms is not None
    assert ip == "1.1.1.1"
    assert sent_targets == ["1.1.1.1"]


def test_snmp_walk_limit_256_and_ifname_fallback(monkeypatch, tmp_path):
    walk_calls = []

    def fake_roundtrip(_sock, _ip, _comm, oids, _pdu):
        return [(o, "CoreSW" if o.endswith(".5.0") else 100) for o in oids]

    def fake_walk(_sock, _ip, _comm, base_oid, max_entries=64, max_repetitions=16):
        walk_calls.append((base_oid, max_entries, max_repetitions))
        if base_oid == "1.3.6.1.2.1.2.2.1.2":
            # 80 generic interface descriptions without port numbering so ifName fallback runs
            return ({i: f"Ethernet Controller Alpha-{chr(65 + (i % 26))}" for i in range(1, 81)}, "GETBULK")
        if base_oid == "1.3.6.1.2.1.31.1.1.1.1":
            return ({80: "Gi1/0/48"}, "GETBULK")
        return ({}, "GETBULK")

    monkeypatch.setattr(snmp_mod, "_snmp_udp_roundtrip", fake_roundtrip)
    monkeypatch.setattr(snmp_mod, "_snmp_walk_table", fake_walk)

    mgr = SnmpSwitchManager(settings_path=tmp_path / "snmp.json")
    st = asyncio.run(
        mgr.query("192.0.2.2", "public", port_id="Gi1/0/48", port_number=48, demo_mode=False)
    )
    assert walk_calls[0] == ("1.3.6.1.2.1.2.2.1.2", 256, 24)
    assert walk_calls[1] == ("1.3.6.1.2.1.31.1.1.1.1", 256, 24)
    assert st.matched_port == "Gi1/0/48"


def test_pcap_filename_has_date_and_stress_resets_on_error(monkeypatch, tmp_path):
    with TestClient(app) as client:
        from app.main import runtime
        runtime.audit_store = AuditStore(db_path=tmp_path / "p1_misc.db")
        client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})

        r_pcap = client.post("/api/audit/pcap/start", json={"duration_sec": 5.0, "filter_preset": "all"})
        assert r_pcap.status_code == 200
        fname = r_pcap.json()["audit"]["pcap"]["filename"]
        assert re.match(r"^jacktrace_\d{8}_\d{6}(?:_\d{3})?\.pcap$", fname), fname

        # Stress test failure in live branch must clear running flag rather than lock out
        from app.models import LinkTelemetry
        prev_carrier = runtime._prev_carrier
        runtime._prev_carrier = True
        runtime.demo_mode = False
        try:
            monkeypatch.setattr(
                "app.main.read_link_telemetry",
                lambda iface: LinkTelemetry(iface=iface, carrier_up=True, operstate="up", speed_mbps=1000, duplex="Full"),
            )
            monkeypatch.setattr("app.routers.core.run_line_stress_test", lambda *_a: (_ for _ in ()).throw(RuntimeError("boom")))
            r_st = client.post("/api/stress", json={"count": 5})
            assert r_st.status_code == 200
            time.sleep(0.15)
            snap = client.get("/api/snapshot").json()
            assert snap["stress"]["running"] is False
            assert "Error: boom" in snap["stress"]["verdict"]
        finally:
            runtime._prev_carrier = prev_carrier
            runtime.demo_mode = True
            client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})


def test_frontend_p1_fixes_and_css_rules():
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    css = (BASE_DIR / "static" / "style.css").read_text(encoding="utf-8")
    core_js = (BASE_DIR / "static" / "js" / "views_core.js").read_text(encoding="utf-8")
    pt_js = (BASE_DIR / "static" / "js" / "views_pentest_serial.js").read_text(encoding="utf-8")

    assert "wasActive !== S.pentestUiActive && S.currentView === 'audit'" in pt_js
    assert "else if (act === 'audit')" in core_js
    assert "grid.closest('.faceplate-panel')" in core_js
    assert "Phase 3:" not in html

    pt_hub_start = html.index('id="view-pt-hub"')
    pt_hub_end = html.index("</section>", pt_hub_start)
    pt_hub_html = html[pt_hub_start:pt_hub_end]
    assert 'class="live-hero-top-row"' in pt_hub_html

    for cls in (".live-proto-meta {", ".sub-cell-lbl {", ".foot-strip {"):
        assert cls in css
