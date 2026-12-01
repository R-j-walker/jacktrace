import asyncio
import json
import socket
import struct
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.audit import AuditStore
from app.burnin import BurnInMonitor
from app.diagnostics import parse_iperf3_result
from app.dns_diag import (
    build_dns_query,
    normalize_ptr_query,
    parse_dns_response,
    run_dns_comparison,
)
from app.main import app, runtime
from app.models import L3Connectivity, SubnetScanState, VlanAndNacTelemetry
from app.probes import parse_lldpcli_json
from app.security import evaluate_security_posture
from app.sniffer import (
    PassiveL2Sniffer,
    parse_dhcp_packet_summary,
    parse_lldp_dot3_poe_tlv,
)
from app.snmp_client import (
    SnmpSwitchManager,
    _aes128_encrypt_block,
    _aes128_expand_key,
    aes128_cfb_decrypt,
    aes128_cfb_encrypt,
    decode_snmp_v3_response,
    encode_snmp_v3_request,
    snmpv3_localize_key,
)

BASE_DIR = Path(__file__).resolve().parent.parent


# ============================================================
# 1. INTERACTIVE WEBSOCKET PHONE COMPANION
# ============================================================


def test_mobile_ws_and_remote_actions_with_portal_auth():
    with TestClient(app) as client:
        orig_demo = runtime.demo_mode
        runtime.demo_mode = True
        try:
            tok = runtime.auth_mgr.portal_token
            # Simulate a LAN phone client using X-Forwarded-For / non-local host header behavior via is_forwarded_loopback
            hdrs = {"x-forwarded-for": "192.0.2.55"}
            res_unauth = client.post("/api/mobile/blink", json={"mode": "speed-cycle"}, headers=hdrs)
            assert res_unauth.status_code == 401

            # Authorized via QR portal token
            with client.websocket_connect(f"/ws/mobile?token={tok}") as ws:
                init_payload = ws.receive_json()
                assert "autotest_verdict" in init_payload
                assert "blink" in init_payload
                assert "burnin" in init_payload
                ws.send_text("ping")
                pong_payload = ws.receive_json()
                assert pong_payload["hostname"] == init_payload["hostname"]

            res_blink = client.post(
                f"/api/mobile/blink?token={tok}",
                json={"mode": "speed-cycle"},
                headers=hdrs,
            )
            assert res_blink.status_code == 200
            assert res_blink.json()["blink"]["active"] is True

            # Toggle back off
            res_blink2 = client.post(
                f"/api/mobile/blink?token={tok}",
                json={"mode": "speed-cycle"},
                headers=hdrs,
            )
            assert res_blink2.status_code == 200
            assert res_blink2.json()["blink"]["active"] is False

            res_at = client.post(f"/api/mobile/autotest?token={tok}", headers=hdrs)
            assert res_at.status_code == 200
            assert "autotest_verdict" in res_at.json()

            res_save = client.post(
                f"/api/mobile/save?token={tok}",
                json={"notes": "P4 mobile note"},
                headers=hdrs,
            )
            assert res_save.status_code == 200
            saved = res_save.json()["saved"]
            row_id = saved["id"]

            res_note = client.post(
                f"/api/mobile/port/{row_id}/notes?token={tok}",
                json={"notes": "Updated on phone"},
                headers=hdrs,
            )
            assert res_note.status_code == 200
            recent = res_note.json()["audit"]["recent_ports"]
            assert any(p["id"] == row_id and p["notes"] == "Updated on phone" for p in recent)

            # Cleanup test drop using local request
            del_res = client.delete(f"/api/audit/port/{row_id}")
            assert del_res.status_code == 200
        finally:
            runtime.demo_mode = orig_demo


# ============================================================
# 2. UPGRADED iPERF3 (UPLOAD / -R / --bidir / -u UDP / -P)
# ============================================================


def test_parse_iperf3_result_all_modes_and_api():
    up_json = json.dumps({
        "end": {
            "sum_sent": {"bits_per_second": 941_000_000, "retransmits": 3},
            "sum_received": {"bits_per_second": 940_000_000},
        }
    })
    res_up = parse_iperf3_result(up_json, mode="upload")
    assert res_up["tx_mbps"] == 941.0
    assert res_up["rx_mbps"] is None
    assert res_up["retransmits"] == 3

    dl_json = json.dumps({
        "end": {
            "sum_sent": {"bits_per_second": 935_000_000, "retransmits": 1},
            "sum_received": {"bits_per_second": 938_500_000},
        }
    })
    res_dl = parse_iperf3_result(dl_json, mode="download")
    assert res_dl["tx_mbps"] is None
    assert res_dl["rx_mbps"] == 938.5
    assert res_dl["retransmits"] == 1

    bidir_json = json.dumps({
        "end": {
            "sum_sent": {"bits_per_second": 910_000_000, "retransmits": 2},
            "sum_received": {"bits_per_second": 909_000_000},
            "sum_sent_bidir_reverse": {"bits_per_second": 925_000_000, "retransmits": 4},
            "sum_received_bidir_reverse": {"bits_per_second": 922_300_000},
        }
    })
    res_bi = parse_iperf3_result(bidir_json, mode="bidir")
    assert res_bi["tx_mbps"] == 910.0
    assert res_bi["rx_mbps"] == 922.3
    assert res_bi["retransmits"] == 6

    udp_json = json.dumps({
        "end": {
            "sum": {
                "bits_per_second": 99_800_000,
                "jitter_ms": 0.146,
                "lost_packets": 2,
                "lost_percent": 0.03,
            }
        }
    })
    res_udp = parse_iperf3_result(udp_json, mode="udp")
    assert res_udp["tx_mbps"] == 99.8
    assert res_udp["jitter_ms"] == 0.15
    assert res_udp["lost_packets"] == 2
    assert res_udp["lost_percent"] == 0.03

    with TestClient(app) as client:
        orig_demo = runtime.demo_mode
        runtime.demo_mode = True
        try:
            r_bi = client.post(
                "/api/diag/iperf/client",
                json={"target": "192.0.2.50", "duration_sec": 3, "port": 5201, "mode": "bidir", "streams": 4},
            )
            assert r_bi.status_code == 200
            ipf = r_bi.json()["diagnostics"]["iperf"]
            assert ipf["mode"] == "bidir"
            assert ipf["streams"] == 4
            assert ipf["tx_mbps"] > 0 and ipf["rx_mbps"] > 0

            r_udp = client.post(
                "/api/diag/iperf/client",
                json={"target": "192.0.2.50", "duration_sec": 3, "mode": "udp", "udp_bitrate_mbps": 250},
            )
            assert r_udp.status_code == 200
            ipf_u = r_udp.json()["diagnostics"]["iperf"]
            assert ipf_u["mode"] == "udp"
            assert ipf_u["tx_mbps"] == 250.0
            assert ipf_u["jitter_ms"] is not None
        finally:
            runtime.demo_mode = orig_demo


# ============================================================
# 3. CONTINUOUS MTR PATH MONITOR
# ============================================================


def test_continuous_mtr_monitor_start_and_stop():
    with TestClient(app) as client:
        orig_demo = runtime.demo_mode
        runtime.demo_mode = True
        try:
            r_start = client.post("/api/diag/mtr/start", json={"target": "1.1.1.1", "iface_mode": "auto"})
            assert r_start.status_code == 200
            # Wait briefly for discovery + cycle 1
            deadline = time.monotonic() + 3.0
            mtr_state = {}
            while time.monotonic() < deadline:
                snap = client.get("/api/snapshot").json()
                mtr_state = snap["diagnostics"]["mtr"]
                if mtr_state.get("cycles", 0) >= 1 and len(mtr_state.get("hops", [])) >= 4:
                    break
                time.sleep(0.1)
            assert mtr_state["running"] is True
            assert mtr_state["cycles"] >= 1
            hop1 = mtr_state["hops"][0]
            assert hop1["sent"] >= 1
            assert hop1["avg_ms"] is not None

            r_stop = client.post("/api/diag/mtr/stop")
            assert r_stop.status_code == 200
            assert r_stop.json()["diagnostics"]["mtr"]["running"] is False
        finally:
            runtime.diag.stop_mtr(notify=False)
            runtime.demo_mode = orig_demo


# ============================================================
# 4. 802.3bt PoE++ LLDP TLV & PASSIVE ROGUE DHCP + DORA TIMING
# ============================================================


def _build_dhcp_eth_frame(msg_type: int, xid: int, src_mac: bytes, server_ip: str, yiaddr: str, router_ip: str) -> bytes:
    boot_op = 1 if msg_type in (1, 3) else 2
    ci = b"\x00\x00\x00\x00"
    yi = socket.inet_aton(yiaddr) if yiaddr != "0.0.0.0" else b"\x00\x00\x00\x00"
    si = socket.inet_aton(server_ip) if server_ip != "0.0.0.0" else b"\x00\x00\x00\x00"
    bootp = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        boot_op, 1, 6, 0, xid, 0, 0, ci, yi, si, ci,
        b"\x02\xaa\xbb\xcc\xdd\xee" + b"\x00" * 10, b"\x00" * 64, b"\x00" * 128,
    )
    opts = bytearray(b"\x63\x82\x53\x63")
    opts.extend(b"\x35\x01" + bytes([msg_type]))
    if server_ip != "0.0.0.0":
        opts.extend(b"\x36\x04" + socket.inet_aton(server_ip))
    if router_ip != "0.0.0.0":
        opts.extend(b"\x03\x04" + socket.inet_aton(router_ip))
    opts.extend(b"\x01\x04" + socket.inet_aton("255.255.255.0"))
    opts.extend(b"\xff")
    payload = bootp + bytes(opts)
    if len(payload) < 300:
        payload += b"\x00" * (300 - len(payload))
    udp_hdr = struct.pack("!HHHH", 68 if boot_op == 1 else 67, 67 if boot_op == 1 else 68, 8 + len(payload), 0)
    src_ip_b = socket.inet_aton(server_ip if boot_op == 2 else "0.0.0.0")
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp_hdr) + len(payload), 1, 0, 64, 17, 0, src_ip_b, b"\xff\xff\xff\xff")
    eth_hdr = b"\xff\xff\xff\xff\xff\xff" + src_mac + struct.pack("!H", 0x0800)
    return eth_hdr + ip_hdr + udp_hdr + payload


def test_poe_8023bt_tlv_and_passive_dhcp_rogue_dora():
    # Build 29-byte IEEE 802.3bt Class 8 Type 4 (90W, Alt A 45.0W + Alt B 45.0W) TLV
    tlv_bt4 = (
        b"\x00\x12\x0f\x02"  # OUI + Subtype 2
        + bytes([0x07, 1, 5])  # supported+enabled, pair, legacy class-4
        + bytes([0x21]) + struct.pack("!HH", 300, 300)  # Type 2 30.0W
        + struct.pack("!HHHH", 450, 450, 450, 450)      # Mode A/B 45.0W + 45.0W = 90.0W
        + struct.pack("!H", (3 << 8) | 8)               # 4-pair powered + Class 8
        + bytes([0])
        + struct.pack("!H", 900)                        # PSE Max 90.0W
        + bytes([0, 0, 0, 0])
    )
    parsed_bt4 = parse_lldp_dot3_poe_tlv(tlv_bt4)
    assert parsed_bt4 is not None
    assert parsed_bt4["standard"] == "802.3bt PoE++ (Type 4)"
    assert parsed_bt4["four_pair"] is True
    assert parsed_bt4["power_class"] == "class-8"
    assert parsed_bt4["allocated_watts"] == 90.0
    assert parsed_bt4["pse_max_watts"] == 90.0

    # lldpcli JSON classification for Class 6 Type 3
    lldp_raw = json.dumps({
        "lldp": {
            "interface": [{
                "eth0": {
                    "chassis": {"CoreSW": {"descr": "Cisco Catalyst 9300", "capability": [{"type": "Bridge", "enabled": True}]}},
                    "port": {
                        "id": {"type": "ifname", "value": "Gi1/0/12"},
                        "power": {"supported": "yes", "enabled": "yes", "type": "3", "class": "class-6", "allocated": 60000},
                    },
                }
            }]
        }
    })
    _sw, poe_bt3, _nat, _nn, _vv = parse_lldpcli_json(lldp_raw, "eth0")
    assert poe_bt3.standard == "802.3bt PoE++ (Type 3)"
    assert poe_bt3.four_pair is True
    assert poe_bt3.allocated_watts == 60.0

    # Passive continuous DHCP capture: DISCOVER -> ACK DORA timing + 2 servers -> Rogue DHCP flag
    snf = PassiveL2Sniffer("eth0")
    xid = 0x1234ABCD
    disc = _build_dhcp_eth_frame(1, xid, b"\x02\x11\x22\x33\x44\x01", "0.0.0.0", "0.0.0.0", "0.0.0.0")
    off1 = _build_dhcp_eth_frame(2, xid, b"\x02\x11\x22\x33\x44\x02", "192.0.2.1", "192.0.2.50", "192.0.2.1")
    ack1 = _build_dhcp_eth_frame(5, xid, b"\x02\x11\x22\x33\x44\x02", "192.0.2.1", "192.0.2.50", "192.0.2.1")
    off_rogue = _build_dhcp_eth_frame(2, 0x99887766, b"\x02\x11\x22\x33\x44\x99", "192.0.2.250", "192.0.2.99", "192.0.2.250")

    parsed_off = parse_dhcp_packet_summary(off1[14:], "02:11:22:33:44:02")
    assert parsed_off is not None and parsed_off["server_ip"] == "192.0.2.1"

    snf._inspect_frame(disc)
    time.sleep(0.015)
    snf._inspect_frame(off1)
    snf._inspect_frame(ack1)
    snf._inspect_frame(off_rogue)

    snap = snf.snapshot()
    assert len(snap["passive_dhcp_offers"]) == 2
    assert snap["passive_dora_ms"] is not None and snap["passive_dora_ms"] >= 5.0

    sec = evaluate_security_posture(
        [],
        snap,
        VlanAndNacTelemetry(native_vlan=10),
        L3Connectivity(ipv4_address="192.0.2.50", gateway_ip="192.0.2.1"),
        SubnetScanState(),
    )
    assert sec.rogue_dhcp_detected is True
    assert any(not o.authorized and o.server_ip == "192.0.2.250" for o in sec.dhcp_offers)


# ============================================================
# 5. BURN-IN SQLITE RUN HISTORY & TIMESTAMPED CSVs
# ============================================================


def test_burnin_run_history_and_api(tmp_path):
    mon = BurnInMonitor(csv_path=tmp_path / "latest.csv")

    async def _run_two():
        await mon.start("eth0", "192.0.2.1", duration_min=15, interval_sec=0.5, demo_mode=True)
        mon.record_tick(True, 1000, 0, 1.1, elapsed_s=1)
        st1 = mon.stop(notify=False)
        r1 = st1.run_id

        await mon.start("eth0", "192.0.2.2", duration_min=30, interval_sec=0.5, demo_mode=True)
        mon.record_tick(False, None, 4, None, elapsed_s=2)
        st2 = mon.stop(notify=False)
        r2 = st2.run_id
        return r1, r2

    r1, r2 = asyncio.run(_run_two())
    assert r1 and r2 and r1 != r2
    hist = mon.list_history(limit=10)
    assert len(hist) >= 2
    assert hist[0].run_id == r2
    assert hist[0].verdict == "FAIL"

    csv_text = b"".join(mon.iter_run_csv_chunks(r1)).decode("utf-8")
    assert "row_type,timestamp_utc" in csv_text
    assert "SAMPLE," in csv_text

    # Reject path traversal
    bad_raised = False
    try:
        list(mon.iter_run_csv_chunks("../evil"))
    except ValueError:
        bad_raised = True
    assert bad_raised

    assert mon.delete_run(r1) is True
    assert all(r.run_id != r1 for r in mon.list_history())

    # Route test via runtime burnin isolated to tmp_path temporarily
    orig_bi = runtime.burnin
    runtime.burnin = mon
    try:
        with TestClient(app) as client:
            h_res = client.get("/api/diag/burnin/history")
            assert h_res.status_code == 200
            assert any(x["run_id"] == r2 for x in h_res.json()["runs"])

            dl_res = client.get(f"/api/diag/burnin/runs/{r2}.csv")
            assert dl_res.status_code == 200
            assert "SAMPLE," in dl_res.text

            del_res = client.delete(f"/api/diag/burnin/runs/{r2}")
            assert del_res.status_code == 200
            assert all(x["run_id"] != r2 for x in mon.list_history())
    finally:
        runtime.burnin = orig_bi


# ============================================================
# 6. SNMPv3 (AES-128-CFB / SHA / SHA256 / MD5) + ifName WALK
# ============================================================


def test_snmpv3_aes_usm_crypto_and_ifname_query():
    # NIST FIPS-197 Appendix B + SP800-38A CFB128
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    assert _aes128_encrypt_block(_aes128_expand_key(key), pt) == bytes.fromhex("3925841d02dc09fbdc118597196a0b32")

    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    cfb_pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
    cfb_ct = aes128_cfb_encrypt(key, iv, cfb_pt)
    assert cfb_ct == bytes.fromhex("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b")
    assert aes128_cfb_decrypt(key, iv, cfb_ct) == cfb_pt

    eng_id = bytes.fromhex("80001f8880e9630000d61ff449")
    assert len(snmpv3_localize_key("authpass123", eng_id, "MD5")) == 16
    assert len(snmpv3_localize_key("authpass123", eng_id, "SHA")) == 20
    assert len(snmpv3_localize_key("authpass123", eng_id, "SHA256")) == 32

    # Encode/Decode authNoPriv & authPriv roundtrip
    for sec_lvl in ("authNoPriv", "authPriv"):
        pkt = encode_snmp_v3_request(
            username="netops",
            oids=["1.3.6.1.2.1.1.5.0"],
            engine_id=eng_id,
            engine_boots=4,
            engine_time=120,
            sec_level=sec_lvl,
            auth_proto="SHA",
            auth_pass="SuperSecretAuth!",
            priv_proto="AES",
            priv_pass="SuperSecretPriv!",
            req_id=42,
            pdu_tag=0xA2,
            salt=b"\x01\x02\x03\x04\x05\x06\x07\x08",
        )
        rid, err_s, err_i, pairs, ptag = decode_snmp_v3_response(
            pkt,
            sec_level=sec_lvl,
            auth_proto="SHA",
            auth_pass="SuperSecretAuth!",
            priv_proto="AES",
            priv_pass="SuperSecretPriv!",
        )
        assert rid == 42
        assert err_s == 0 and err_i == 0
        assert ptag == 0xA2
        assert pairs[0][0] == "1.3.6.1.2.1.1.5.0"

    # Tampered packet fails HMAC
    bad_pkt = bytearray(pkt)
    bad_pkt[-5] ^= 0xFF
    tamper_failed = False
    try:
        decode_snmp_v3_response(
            bytes(bad_pkt),
            sec_level="authPriv",
            auth_proto="SHA",
            auth_pass="SuperSecretAuth!",
            priv_proto="AES",
            priv_pass="SuperSecretPriv!",
        )
    except ValueError:
        tamper_failed = True
    assert tamper_failed

    # API test in demo mode ensures v3 settings + if_names + zero leaked passphrases
    with TestClient(app) as client:
        orig_demo = runtime.demo_mode
        runtime.demo_mode = True
        try:
            r = client.post(
                "/api/snmp/query",
                json={
                    "target_ip": "192.0.2.2",
                    "version": "v3",
                    "v3_username": "noc_admin",
                    "v3_sec_level": "authPriv",
                    "v3_auth_proto": "SHA",
                    "v3_auth_pass": "SecretAuth99",
                    "v3_priv_pass": "SecretPriv99",
                },
            )
            assert r.status_code == 200
            body_txt = r.text
            assert "SecretAuth99" not in body_txt
            assert "SecretPriv99" not in body_txt
            snmp_st = r.json()["snmp"]
            assert snmp_st["version"] == "v3"
            assert snmp_st["has_auth_pass"] is True
            assert snmp_st["has_priv_pass"] is True
            assert len(snmp_st["if_names"]) >= 5
            assert snmp_st["matched_if_name"] != "—"
        finally:
            runtime.demo_mode = orig_demo


# ============================================================
# 7. PER-INTERFACE DNS DIAGNOSTICS (A / AAAA / PTR / SRV / TXT)
# ============================================================


def _build_synthetic_dns_response(txid: int, qname: str, qtype: int, rdata: bytes) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q = bytearray()
    for lbl in qname.strip(".").split("."):
        b = lbl.encode("ascii")
        q.append(len(b))
        q.extend(b)
    q.append(0)
    question = bytes(q) + struct.pack("!HH", qtype, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 300, len(rdata)) + rdata
    return hdr + question + answer


def _encode_dns_labels(name: str) -> bytes:
    buf = bytearray()
    for lbl in name.strip(".").split("."):
        b = lbl.encode("ascii")
        buf.append(len(b))
        buf.extend(b)
    buf.append(0)
    return bytes(buf)


def test_dns_wire_codecs_and_comparison_api():
    assert normalize_ptr_query("1.1.1.1") == "1.1.1.1.in-addr.arpa"

    pkt_a, tid_a = build_dns_query("example.com", "A", txid=0x1122)
    resp_a = _build_synthetic_dns_response(tid_a, "example.com", 1, socket.inet_aton("93.184.216.34"))
    rc, recs, ttl, tc = parse_dns_response(resp_a, tid_a)
    assert rc == "NOERROR" and recs == ["93.184.216.34"] and ttl == 300 and tc is False

    resp_aaaa = _build_synthetic_dns_response(0x2233, "example.com", 28, socket.inet_pton(socket.AF_INET6, "2606:2800:220:1::248"))
    rc6, recs6, _, _ = parse_dns_response(resp_aaaa, 0x2233)
    assert rc6 == "NOERROR" and recs6 == ["2606:2800:220:1::248"]

    resp_ptr = _build_synthetic_dns_response(0x3344, "1.1.1.1.in-addr.arpa", 12, _encode_dns_labels("one.one.one.one"))
    rc_p, recs_p, _, _ = parse_dns_response(resp_ptr, 0x3344)
    assert rc_p == "NOERROR" and recs_p == ["one.one.one.one"]

    srv_rdata = struct.pack("!HHH", 10, 5, 5060) + _encode_dns_labels("sip.example.com")
    resp_srv = _build_synthetic_dns_response(0x4455, "_sip._tcp.example.com", 33, srv_rdata)
    rc_s, recs_s, _, _ = parse_dns_response(resp_srv, 0x4455)
    assert rc_s == "NOERROR" and recs_s == ["10 5 5060 sip.example.com"]

    txt_payload = b"\x0cv=spf1 -all"
    resp_txt = _build_synthetic_dns_response(0x5566, "example.com", 16, txt_payload)
    rc_t, recs_t, _, _ = parse_dns_response(resp_txt, 0x5566)
    assert rc_t == "NOERROR" and recs_t == ["v=spf1 -all"]

    # Demo DNS comparison + POST /api/diag/dns API
    qn, rt_norm, d_res, cons, summ = run_dns_comparison("1.1.1.1", "PTR", system_dns="192.0.2.5", demo_mode=True)
    assert qn == "1.1.1.1.in-addr.arpa" and rt_norm == "PTR" and cons is True and len(d_res) == 4

    with TestClient(app) as client:
        orig_demo = runtime.demo_mode
        runtime.demo_mode = True
        try:
            res = client.post(
                "/api/diag/dns",
                json={"query": "google.com", "record_type": "AAAA", "iface_mode": "wifi"},
            )
            assert res.status_code == 200
            dns_st = res.json()["diagnostics"]["dns"]
            assert dns_st["record_type"] == "AAAA"
            assert dns_st["consistent"] is True
            assert len(dns_st["results"]) == 4
        finally:
            runtime.demo_mode = orig_demo


# ============================================================
# 8. P4 UI STRUCTURE & DESIGN INVARIANTS
# ============================================================


def test_p4_frontend_markers_and_sunlight_safety():
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    m_html = (BASE_DIR / "static" / "mobile.html").read_text(encoding="utf-8")
    m_js = (BASE_DIR / "static" / "mobile.js").read_text(encoding="utf-8")
    views_diag = (BASE_DIR / "static" / "js" / "views_diag.js").read_text(encoding="utf-8")

    for marker in (
        'id="dtab-dns"',
        'id="diag-pane-dns"',
        'id="btn-mtr-toggle"',
        'id="mtr-table"',
        'id="iperf-mode-chips"',
        'id="iperf-stream-chips"',
        'id="btn-bi-history"',
        'id="bi-history-list"',
        'id="btn-snmp-v3"',
        'id="snmp-ifnames"',
    ):
        assert marker in html, f"Missing P4 UI marker: {marker}"

    for m_marker in ('id="m-remote-card"', 'id="m-ws-badge"', 'id="m-btn-blink"', 'id="m-btn-save"', 'id="m-btn-autotest"'):
        assert m_marker in m_html

    assert "/ws/mobile" in m_js
    assert 'onclick="' not in m_html

    for bad in ("color:#fff", "color:#ffffff", "color:#f4f4f5", "color:#f8fafc", "color:#d4d4d8", "color:#e4e4e7"):
        assert bad not in views_diag
