"""Tests for high-leverage upgrades: SNMP live full-switch faceplate, Serial ergonomics, and Wi-Fi QBSS/11k-v-r/roam walk."""

from __future__ import annotations

import asyncio
import pathlib

from fastapi.testclient import TestClient

from app.main import app, runtime
from app.serial_console import SerialConsoleManager, score_autobaud_response
from app.snmp_client import (
    build_snmp_port_entries,
    decode_fdb_mac_from_suffix,
    extract_fdb_macs_for_if_index,
)
from app.wifi_survey import parse_iw_scan_output


def test_snmp_port_entries_and_fdb_decoding():
    if_map = {
        1: "GigabitEthernet1/0/1",
        2: "GigabitEthernet1/0/2",
        10: "FastEthernet1/0/10",
        100: "Vlan10",
        101: "Null0",
        102: "Port-channel1",
        103: "Loopback0",
    }
    ifname_map = {
        1: "Gi1/0/1",
        2: "Gi1/0/2",
        10: "Fa1/0/10",
        100: "Vl10",
        101: "Nu0",
        102: "Po1",
        103: "Lo0",
    }
    alias_map = {1: "UPLINK-CORE", 2: "DESK-W02", 10: "PRINTER-100M"}
    oper_map = {1: 1, 2: 2, 10: 1}
    admin_map = {1: 1, 2: 2, 10: 1}
    highspeed_map = {1: 1000, 2: 0}
    speed_map = {10: 100_000_000}

    entries = build_snmp_port_entries(
        if_map, ifname_map, alias_map, oper_map, admin_map, highspeed_map, speed_map
    )
    assert [e.port_number for e in entries] == [1, 2, 10]
    assert entries[0].if_alias == "UPLINK-CORE"
    assert entries[0].oper_up is True and entries[0].speed_mbps == 1000
    assert entries[1].admin_down is True and entries[1].oper_up is False
    assert entries[2].speed_mbps == 100 and entries[2].oper_up is True

    # BRIDGE-MIB (6 arcs) and Q-BRIDGE-MIB (vlan + 6 arcs)
    assert decode_fdb_mac_from_suffix("2.0.0.0.0.16") == "02:00:00:00:00:10"
    assert decode_fdb_mac_from_suffix("20.240.159.194.0.0.2") == "F0:9F:C2:00:00:02"
    assert decode_fdb_mac_from_suffix("bad.suffix") is None
    assert decode_fdb_mac_from_suffix("300.0.0.0.0.1") is None

    bp_if = {12: 1, 17: 2}
    fdb = {
        "2.0.0.0.0.16": 12,
        "20.240.159.194.0.0.2": 12,
        "2.0.0.0.0.99": 17,
    }
    assert extract_fdb_macs_for_if_index(bp_if, fdb, 1) == [
        "02:00:00:00:00:10",
        "F0:9F:C2:00:00:02",
    ]


def test_snmp_demo_query_returns_full_faceplate_telemetry():
    orig_demo = runtime.demo_mode
    runtime.demo_mode = True
    try:
        with TestClient(app) as client:
            r = client.post("/api/snmp/query", json={"target_ip": "192.0.2.2", "community": "public"})
            assert r.status_code == 200
            sn = r.json()["snmp"]
            assert len(sn["ports"]) >= 24
            assert sn["ports_total_count"] == len(sn["ports"])
            assert sn["ports_up_count"] > 0
            assert sn["matched_if_alias"]
            assert len(sn["matched_port_macs"]) >= 1
    finally:
        runtime.demo_mode = orig_demo


def test_serial_autobaud_scoring_backup_and_macros(tmp_path: pathlib.Path):
    assert score_autobaud_response(b"") == 0
    assert score_autobaud_response(b"\xfe\x80\xff\x00\x9c\xaa\x11") == 0
    s_prompt = score_autobaud_response(b"\r\nSW-CORE-FL2> ")
    s_plain = score_autobaud_response(b"hello world")
    assert s_prompt > s_plain > 0

    mgr = SerialConsoleManager(data_dir=tmp_path)
    st = mgr.autobaud_connect("/dev/ttyUSB0", demo_mode=True)
    assert st.connected is True
    assert st.baud == 9600
    assert "Auto-Baud" in st.status

    info = mgr.backup_running_config(vendor="auto", demo_mode=True)
    assert info.filename.endswith(".cfg")
    assert info.size_bytes > 50
    cfg_path = mgr.resolve_backup_path(info.filename)
    assert "SW-CORE-FL2" in cfg_path.read_text(encoding="utf-8")

    saved = mgr.save_macros([("show err", "show interfaces counters errors")])
    assert len(saved) == 1
    assert mgr.get_macros()[0].label == "show err"
    mgr.disconnect()


def test_serial_api_autobaud_backup_traversal_and_macros():
    orig_demo = runtime.demo_mode
    runtime.demo_mode = True
    try:
        with TestClient(app) as client:
            r_ab = client.post("/api/serial/autobaud", json={"port": "/dev/ttyS0"})
            assert r_ab.status_code == 200
            assert r_ab.json()["serial"]["connected"] is True

            r_bak = client.post("/api/serial/backup-config", json={"vendor": "cisco"})
            assert r_bak.status_code == 200
            fname = r_bak.json()["serial"]["last_backup_file"]
            assert fname.endswith(".cfg")

            r_dl = client.get(f"/api/serial/backups/{fname}")
            assert r_dl.status_code == 200
            assert "SW-CORE-FL2" in r_dl.text

            # Path traversal & invalid names must be rejected
            assert client.get("/api/serial/backups/..%2Fsecret.cfg").status_code in (400, 404)
            assert client.get("/api/serial/backups/badname.txt").status_code == 400

            # Valid macro save + control-char rejection
            r_m = client.post(
                "/api/serial/macros",
                json={"macros": [{"label": "poe", "command": "show power inline"}]},
            )
            assert r_m.status_code == 200
            assert r_m.json()["serial"]["macros"][0]["label"] == "poe"

            r_bad = client.post(
                "/api/serial/macros",
                json={"macros": [{"label": "bad", "command": "show ver\r\nreload"}]},
            )
            assert r_bad.status_code == 400

            client.post("/api/serial/disconnect")
    finally:
        runtime.serial_mgr.disconnect()
        runtime.demo_mode = orig_demo


def test_wifi_qbss_and_11kvr_parsing():
    sample_iw = """BSS f0:9f:c2:00:00:02(on wlan0) -- associated
\tfreq: 5300
\tsignal: -54.00 dBm
\tSSID: Corp-5G-Office
\tHT operation:
\t\t * primary channel: 60
\tVHT operation:
\t\t * channel width: 1 (80 MHz)
\t\t * center freq segment 1: 58
\tBSS Load:
\t\t * station count: 14
\t\t * channel utilisation: 72/255
\t\t * available admission capacity: 0
\tRM enabled capabilities:
\t\tCapabilities: 0x73 0xc0 0x00 0x00 0x00
\tExtended capabilities:
\t\t * BSS Transition
\tRSN:
\t\t * Authentication suites: FT/802.1X
\tMobility domain:
\t\t * MDID: 0x1234
"""
    nets = parse_iw_scan_output(sample_iw)
    assert len(nets) == 1
    ap = nets[0]
    assert ap.station_count == 14
    assert ap.channel_util_pct == 28
    assert ap.roam_caps == ["11k", "11v", "11r"]
    assert ap.width_mhz == 80


def test_wifi_roam_walk_api():
    orig_demo = runtime.demo_mode
    runtime.demo_mode = True
    try:
        with TestClient(app) as client:
            r_start = client.post("/api/wifi/walk/start", json={"bssid": "", "mode": "roam"})
            assert r_start.status_code == 200
            walk = r_start.json()["wifi"]["walk"]
            assert walk["running"] is True
            assert walk["mode"] == "roam"

            # Wait briefly for demo loop sample 1
            async def _wait_sample():
                for _ in range(20):
                    if runtime.wifi_mgr.state.walk.samples:
                        break
                    await asyncio.sleep(0.05)

            asyncio.run(_wait_sample())
            assert len(runtime.wifi_mgr.state.walk.samples) >= 1
            assert runtime.wifi_mgr.state.walk.samples[0].bssid != ""

            r_stop = client.post("/api/wifi/walk/stop")
            assert r_stop.status_code == 200
            assert r_stop.json()["wifi"]["walk"]["running"] is False
    finally:
        runtime.wifi_mgr.stop_walk(notify=False)
        runtime.demo_mode = orig_demo
