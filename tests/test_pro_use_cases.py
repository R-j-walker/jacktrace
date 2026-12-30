"""Tests for Pro Use-Case Features: Fiber/SFP+ Optics, SLA Probe, VoIP/QoS, Floorplan & Bench Staging."""

from __future__ import annotations

import base64
import io
import socket
import struct

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.main import app, runtime
from app.models import SlaSample
from app.probes import parse_ethtool_module_dom
from app.staging import DHCP_MAGIC_COOKIE, build_dhcp_reply_packet, parse_dhcp_request_meta
from app.voip_qos import compute_e_model_mos

SAMPLE_SFP_OK = """\
    Vendor name                               : FINISAR CORP.
    Vendor PN                                 : FTLX1471D3BCL
    Vendor SN                                 : FNS0000TEST
    Transceiver type                          : 10G Base-LR
    Connector                                 : LC
    Length (SMF,km)                           : 10km
    Laser wavelength                          : 1310.00nm
    Module temperature                        : 38.50 degrees C / 101.30 degrees F
    Module voltage                            : 3.3100 V
    Laser bias current                        : 34.250 mA
    Laser output power                        : 0.6310 mW / -2.00 dBm
    Receiver signal average optical power     : 0.1995 mW / -7.00 dBm
    Laser output power high alarm threshold   : 1.1220 mW / 0.50 dBm
    Laser output power low alarm threshold    : 0.1514 mW / -8.20 dBm
    Laser rx power high alarm threshold       : 1.1220 mW / 0.50 dBm
    Laser rx power low warning threshold      : 0.0363 mW / -14.40 dBm
    Laser rx power low alarm threshold        : 0.0182 mW / -17.40 dBm
"""

SAMPLE_SFP_WARN = SAMPLE_SFP_OK.replace("0.1995 mW / -7.00 dBm", "0.0282 mW / -15.50 dBm")
SAMPLE_SFP_ALARM = SAMPLE_SFP_OK.replace("0.1995 mW / -7.00 dBm", "0.0100 mW / -20.00 dBm")


def _png_b64(width: int = 120, height: int = 80) -> str:
    im = Image.new("RGB", (width, height), (30, 40, 50))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _build_dhcp_discover(mac: str = "02:AA:BB:CC:DD:01", hostname: str = "cam-01", vendor_class: str = "AXIS") -> bytes:
    pkt = bytearray(236)
    pkt[0] = 1
    pkt[1] = 1
    pkt[2] = 6
    pkt[4:8] = b"\x12\x34\x56\x78"
    pkt[28:34] = bytes.fromhex(mac.replace(":", ""))
    pkt.extend(DHCP_MAGIC_COOKIE)
    pkt.extend(bytes([53, 1, 1]))
    pkt.extend(bytes([12, len(hostname)]) + hostname.encode("ascii"))
    pkt.extend(bytes([60, len(vendor_class)]) + vendor_class.encode("ascii"))
    pkt.extend(bytes([50, 4]) + socket.inet_aton("198.18.0.150"))
    pkt.append(255)
    return bytes(pkt)


# ==================== 1. FIBER / SFP+ OPTICS ====================
def test_parse_ethtool_module_dom_full_msa_and_margins():
    ok = parse_ethtool_module_dom(SAMPLE_SFP_OK)
    assert ok.present is True
    assert ok.status == "OK"
    assert ok.vendor == "FINISAR CORP."
    assert ok.part_number == "FTLX1471D3BCL"
    assert ok.serial_number == "FNS0000TEST"
    assert ok.connector_type == "LC"
    assert "10km" in ok.reach_summary
    assert ok.wavelength_nm == 1310.0
    assert ok.bias_ma == 34.25
    assert ok.tx_power_dbm == -2.0
    assert ok.rx_power_dbm == -7.0
    assert ok.rx_margin_warn_db == 7.4
    assert ok.rx_margin_alarm_db == 10.4
    assert ok.attenuation_db == 5.0

    warn = parse_ethtool_module_dom(SAMPLE_SFP_WARN)
    assert warn.status == "WARN"
    assert warn.rx_margin_warn_db == -1.1

    alarm = parse_ethtool_module_dom(SAMPLE_SFP_ALARM)
    assert alarm.status == "ALARM"
    assert alarm.rx_margin_alarm_db == -2.6


def test_fiber_sfp_10g_demo_scenario_via_api():
    with TestClient(app) as client:
        r = client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "fiber_sfp_10g"})
        assert r.status_code == 200
        snap = client.get("/api/snapshot").json()
        dom = snap["link"]["sfp_dom"]
        assert dom["present"] is True
        assert dom["wavelength_nm"] == 1310.0
        assert dom["tx_power_dbm"] is not None
        assert dom["rx_power_dbm"] is not None
        assert snap["switch"]["port_id"] == "Te1/1/25"


# ==================== 2. SLA PROBE & PROMETHEUS /metrics ====================
def test_sla_ssrf_sqlite_rollups_csv_and_metrics():
    with TestClient(app) as client:
        # SSRF rejection on loopback/private URLs
        bad_http = client.post("/api/sla/config", json={"http_url": "http://127.0.0.1:8080/secret"})
        assert bad_http.status_code == 400
        bad_wh = client.post("/api/sla/config", json={"webhook_url": "http://169.254.169.254/latest/meta-data/"})
        assert bad_wh.status_code == 400

        # Disabled /metrics returns 404
        client.post("/api/sla/config", json={"prometheus_enabled": False})
        assert client.get("/metrics").status_code == 404

        # Enable Prometheus and record samples directly for deterministic rollup math
        assert client.post("/api/sla/config", json={"prometheus_enabled": True, "ping_target": "192.0.2.10"}).status_code == 200
        ts = "2026-12-30 10:00:00"
        # Use current UTC-safe timestamps via manager helper
        from app.sla_probe import _now_iso

        now_ts = _now_iso()
        for ms, up in [(10.0, True), (20.0, True), (30.0, True), (None, False), (100.0, True)]:
            runtime.sla_mgr._record_sample(
                SlaSample(ts=now_ts, up=up, ping_ms=ms, dns_ms=5.0, http_status=200 if up else None, tls_days_left=42, detail="test")
            )
        st = runtime.sla_mgr.snapshot()
        assert st.samples_total >= 5
        assert st.uptime_24h_pct == pytest.approx(80.0, abs=0.1)
        assert st.outages_24h >= 1
        assert st.p95_ping_ms == 100.0

        # Demo start/stop/test-webhook & CSV export
        client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_poe_1g"})
        assert client.post("/api/sla/start").status_code == 200
        assert client.post("/api/sla/test-webhook").status_code == 200
        assert client.post("/api/sla/stop").status_code == 200

        csv_res = client.get("/api/sla/export.csv")
        assert csv_res.status_code == 200
        assert "Timestamp UTC" in csv_res.text
        assert ts or now_ts[:10] in csv_res.text

        # Valid Prometheus exposition output
        client.get("/api/snapshot")
        m_res = client.get("/metrics")
        assert m_res.status_code == 200
        assert "text/plain" in m_res.headers["content-type"]
        assert "jacktrace_link_up{" in m_res.text
        assert "jacktrace_sla_uptime_24h_percent{" in m_res.text
        assert "jacktrace_sla_ping_p95_ms{" in m_res.text

        # Restore disabled state
        client.post("/api/sla/config", json={"prometheus_enabled": False})


# ==================== 3. VOIP / REAL-TIME MEDIA & QOS ====================
def test_voip_e_model_mos_and_demo_api():
    r_exc, mos_exc, gr_exc = compute_e_model_mos(12.0, 1.5, 0.0)
    assert gr_exc == "EXCELLENT"
    assert mos_exc >= 4.2
    assert r_exc > 80.0

    _r_good, mos_good, gr_good = compute_e_model_mos(180.0, 15.0, 2.0)
    assert gr_good in ("GOOD", "FAIR")
    assert 3.4 <= mos_good < mos_exc

    r_poor, mos_poor, gr_poor = compute_e_model_mos(350.0, 60.0, 12.0)
    assert gr_poor == "POOR"
    assert mos_poor < 3.4
    assert r_poor < 60.0

    _r_dead, mos_dead, gr_dead = compute_e_model_mos(None, None, 100.0)
    assert mos_dead == 1.0 and gr_dead == "POOR"

    with TestClient(app) as client:
        client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_poe_1g"})
        r_resp = client.post("/api/voip/responder", json={"enable": True})
        assert r_resp.status_code == 200
        assert r_resp.json()["voip"]["responder_running"] is True

        r_run = client.post("/api/voip/run", json={"target": "192.0.2.20", "packet_count": 20, "interval_ms": 15})
        assert r_run.status_code == 200
        voip = r_run.json()["voip"]
        assert voip["mode"] == "demo"
        assert voip["mos_score"] >= 4.2
        assert voip["r_factor"] > 80.0
        assert len(voip["dscp_results"]) == 3
        assert voip["sip_alg"]["tested"] is True

        r_off = client.post("/api/voip/responder", json={"enable": False})
        assert r_off.status_code == 200
        assert r_off.json()["voip"]["responder_running"] is False


# ==================== 4. FLOORPLAN PIN-DROP & HEATMAP ====================
def test_floorplan_upload_validation_demo_crud_and_pdf():
    with TestClient(app) as client:
        # Reject SVG / HTML uploads
        svg_b64 = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").decode("ascii")
        assert client.post("/api/floorplan/upload", json={"image_b64": svg_b64, "filename": "x.svg"}).status_code == 400
        html_b64 = base64.b64encode(b"<!doctype html><html><script>alert(1)</script></html>").decode("ascii")
        assert client.post("/api/floorplan/upload", json={"image_b64": html_b64, "filename": "x.html"}).status_code == 400

        # Reject oversized payload (> 6 MB limit or > 5 MB image)
        big_b64 = "A" * (6 * 1024 * 1024 + 128)
        assert client.post("/api/floorplan/upload", json={"image_b64": big_b64, "filename": "big.png"}).status_code in (400, 413)

        # Valid PNG base64 upload succeeds
        up = client.post("/api/floorplan/upload", json={"image_b64": _png_b64(), "filename": "office.png"})
        assert up.status_code == 200
        assert up.json()["floorplan"]["has_image"] is True
        img_res = client.get("/api/floorplan/image")
        assert img_res.status_code == 200
        assert img_res.content.startswith(b"\x89PNG")

        # Demo floorplan + pin & Wi-Fi point CRUD
        demo = client.post("/api/floorplan/demo")
        assert demo.status_code == 200
        fp = demo.json()["floorplan"]
        assert fp["has_image"] is True
        assert len(fp["pins"]) >= 4
        assert len(fp["wifi_points"]) >= 5

        add_pin = client.post("/api/floorplan/pins", json={"drop_label": "W-99", "x_pct": 50.0, "y_pct": 50.0, "note": "Rack test"})
        assert add_pin.status_code == 200
        w99 = [p for p in add_pin.json()["floorplan"]["pins"] if p["drop_label"] == "W-99"]
        assert len(w99) == 1

        add_wifi = client.post("/api/floorplan/wifi-points", json={"x_pct": 50.0, "y_pct": 50.0, "rssi_dbm": -55, "ssid": "TestWiFi", "channel": 36})
        assert add_wifi.status_code == 200

        job_name = runtime.audit_store.get_job_full_meta()[0]
        rendered = runtime.floorplan_mgr.render_annotated_png(job_name, {"W-99": "PASS"})
        assert rendered is not None and rendered.startswith(b"\x89PNG")

        # PDF report succeeds with embedded floorplan page
        pdf = client.get("/api/audit/report.pdf")
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF")

        # Cleanup pin, heat points, and map
        del_pin = client.delete(f"/api/floorplan/pins/{w99[0]['id']}")
        assert del_pin.status_code == 200
        clr_heat = client.delete("/api/floorplan/wifi-points")
        assert clr_heat.status_code == 200
        assert clr_heat.json()["floorplan"]["wifi_points"] == []
        del_map = client.delete("/api/floorplan")
        assert del_map.status_code == 200
        assert del_map.json()["floorplan"]["has_image"] is False


# ==================== 5. BENCH STAGING / PRE-DEPLOYMENT KIT ====================
def test_staging_dhcp_packets_wired_guard_and_api(monkeypatch):
    # Packet parser + builder round-trip with Options 43, 66, 150, and boot_file
    disc = _build_dhcp_discover("02:AA:BB:CC:DD:01", "axis-cam-1", "AXIS")
    meta = parse_dhcp_request_meta(disc)
    assert meta is not None
    assert meta["client_mac"] == "02:AA:BB:CC:DD:01"
    assert meta["msg_type"] == 1
    assert meta["hostname"] == "axis-cam-1"
    assert meta["vendor_class"] == "AXIS"
    assert meta["requested_ip"] == "198.18.0.150"

    reply = build_dhcp_reply_packet(
        meta["xid"],
        meta["client_mac"],
        "198.18.0.101",
        "198.18.0.1",
        "255.255.255.0",
        2,
        option_43="0104c000020a",
        option_66="198.18.0.5",
        option_150="198.18.0.6",
        boot_file="pxelinux.0",
    )
    assert reply[0] == 2
    assert socket.inet_ntoa(reply[16:20]) == "198.18.0.101"
    assert reply[108:118] == b"pxelinux.0"
    assert bytes([43, 6]) + bytes.fromhex("0104c000020a") in reply[240:]
    assert bytes([66, 10]) + b"198.18.0.5" in reply[240:]
    assert bytes([150, 4]) + socket.inet_aton("198.18.0.6") in reply[240:]
    assert struct.unpack("!I", reply[4:8])[0] == struct.unpack("!I", meta["xid"])[0]

    # Wired-only guard rejects wlan0 when not in demo mode
    with pytest.raises(ValueError):
        runtime.staging_mgr.toggle_dhcp(True, "wlan0", False)

    # Demo mode lifecycle + formula-safe CSV + print
    with TestClient(app) as client:
        client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_poe_1g"})
        d_on = client.post(
            "/api/staging/dhcp",
            json={
                "enable": True,
                "pool_start": "198.18.0.100",
                "pool_end": "198.18.0.200",
                "option_43": "0104c000020a",
                "option_66": "198.18.0.5",
                "option_150": "198.18.0.6",
            },
        )
        assert d_on.status_code == 200
        assert d_on.json()["staging"]["dhcp_running"] is True

        cap = client.post("/api/staging/capture", json={"asset_tag": "CAM-01", "notes": "=CMD('calc')"})
        assert cap.status_code == 200
        devs = cap.json()["staging"]["devices"]
        assert len(devs) == 1
        dev_id = devs[0]["id"]

        upd = client.post(f"/api/staging/device/{dev_id}/notes", json={"asset_tag": "CAM-01A", "notes": "=SUM(A1)"})
        assert upd.status_code == 200
        assert upd.json()["staging"]["devices"][0]["asset_tag"] == "CAM-01A"

        pr = client.post(f"/api/staging/print/{dev_id}")
        assert pr.status_code == 200
        assert pr.json()["staging"]["devices"][0]["printed"] is True

        csv_res = client.get("/api/staging/export.csv")
        assert csv_res.status_code == 200
        assert "CAM-01A" in csv_res.text
        assert "'=SUM(A1)" in csv_res.text  # formula-injection neutralized

        assert client.post("/api/staging/dhcp", json={"enable": False}).status_code == 200
        assert client.delete(f"/api/staging/device/{dev_id}").status_code == 200
        assert client.post("/api/staging/clear").status_code == 200
