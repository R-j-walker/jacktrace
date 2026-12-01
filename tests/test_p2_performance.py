import sqlite3
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from app import probes as probes_mod
from app.audit import AuditStore
from app.burnin import BurnInMonitor
from app.main import app
from app.sniffer import (
    SKF_AD_VLAN_TAG_PRESENT_OFFSET,
    _BPF_JMP_JA,
    _BPF_JMP_JEQ_K,
    _BPF_JMP_JSET_K,
    _BPF_LDX_B_MSH,
    _BPF_LD_B_ABS,
    _BPF_LD_H_ABS,
    _BPF_LD_H_IND,
    _BPF_LD_W_ABS,
    _BPF_RET_K,
    build_idle_bpf_program,
)
from app.sync_client import SyncManager

BASE_DIR = Path(__file__).resolve().parent.parent


def _eval_cbpf(insns, frame: bytes, vlan_tag_present: bool = False) -> int:
    """Pure-Python Linux classic BPF VM evaluator for validating jump offsets & packet filtering."""
    a = 0
    x = 0
    pc = 0
    while pc < len(insns):
        code, jt, jf, k = insns[pc]
        if code == _BPF_LD_W_ABS:
            if k == SKF_AD_VLAN_TAG_PRESENT_OFFSET:
                a = 1 if vlan_tag_present else 0
            else:
                if k + 4 > len(frame):
                    return 0
                a = struct.unpack("!I", frame[k : k + 4])[0]
        elif code == _BPF_LD_H_ABS:
            if k + 2 > len(frame):
                return 0
            a = struct.unpack("!H", frame[k : k + 2])[0]
        elif code == _BPF_LD_B_ABS:
            if k >= len(frame):
                return 0
            a = frame[k]
        elif code == _BPF_LD_H_IND:
            off = x + k
            if off + 2 > len(frame):
                return 0
            a = struct.unpack("!H", frame[off : off + 2])[0]
        elif code == _BPF_LDX_B_MSH:
            if k >= len(frame):
                return 0
            x = (frame[k] & 0x0F) * 4
        elif code == _BPF_JMP_JA:
            pc += k + 1
            continue
        elif code == _BPF_JMP_JEQ_K:
            pc += (jt if a == k else jf) + 1
            continue
        elif code == _BPF_JMP_JSET_K:
            pc += (jt if (a & k) != 0 else jf) + 1
            continue
        elif code == _BPF_RET_K:
            return k
        else:
            raise AssertionError(f"Unsupported BPF opcode: {hex(code)}")
        pc += 1
    raise AssertionError("BPF fell off end without RET")


def _eth(dst: bytes, eth_type: int, payload: bytes) -> bytes:
    src = b"\x02\x11\x22\x33\x44\x55"
    return dst + src + struct.pack("!H", eth_type) + payload


def _ipv4_pkt(proto: int, sport: int, dport: int, frag_off: int = 0) -> bytes:
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        frag_off,
        64,
        proto,
        0,
        b"\xc0\x00\x02\x0a",
        b"\xc0\x00\x02\x14",
    )
    l4 = struct.pack("!HH", sport, dport) + b"\x00" * 16
    return ip_hdr + l4


def test_idle_bpf_program_filters_correctly():
    insns = build_idle_bpf_program()
    assert len(insns) < 128
    assert insns[-1][0] == _BPF_RET_K

    unicast_mac = b"\x02\xaa\xbb\xcc\xdd\xee"
    bcast_mac = b"\xff\xff\xff\xff\xff\xff"
    mcast_mac = b"\x01\x80\xc2\x00\x00\x0e"

    # Accepted frames
    assert _eval_cbpf(insns, _eth(bcast_mac, 0x0806, b"\x00" * 28)) > 0  # ARP bcast
    assert _eval_cbpf(insns, _eth(mcast_mac, 0x88CC, b"\x00" * 24)) > 0  # LLDP mcast
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0806, b"\x00" * 28)) > 0  # Unicast ARP
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x888E, b"\x00" * 24)) > 0  # EAPOL
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(6, 55000, 443)), vlan_tag_present=True) > 0  # Kernel VLAN
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(17, 68, 67))) > 0  # DHCP UDP
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(17, 161, 51000))) > 0  # SNMP response
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(6, 51234, 445))) > 0  # SMB
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(6, 51234, 80))) > 0  # HTTP

    # IPv6 ICMPv6 accepted, bulk TCP :443 dropped
    ip6_icmp6 = struct.pack("!IHBB16s16s", 0x60000000, 16, 58, 255, b"\x00" * 16, b"\x00" * 16) + b"\x00" * 16
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x86DD, ip6_icmp6)) > 0
    ip6_https = struct.pack("!IHBB16s16s", 0x60000000, 20, 6, 64, b"\x00" * 16, b"\x00" * 16) + struct.pack("!HH", 50000, 443) + b"\x00" * 16
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x86DD, ip6_https)) == 0

    # Dropped bulk unicast frames (HTTPS, iPerf3, SSH, QUIC, IPv4 fragment)
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(6, 55000, 443))) == 0
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(6, 55000, 5201))) == 0
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(6, 55000, 22))) == 0
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(17, 55000, 443))) == 0
    assert _eval_cbpf(insns, _eth(unicast_mac, 0x0800, _ipv4_pkt(6, 55000, 80, frag_off=0x0020))) == 0


def test_sfp_dom_negative_cache_and_root_no_sudo(monkeypatch):
    probes_mod.invalidate_sfp_dom_cache()
    cmds_seen = []

    def fake_run(cmd, timeout=2.0):
        cmds_seen.append(list(cmd))
        return 1, ""

    monkeypatch.setattr(probes_mod.os, "name", "posix")
    monkeypatch.setattr(probes_mod, "_run_cmd", fake_run)
    monkeypatch.setattr(probes_mod.os, "geteuid", lambda: 0, raising=False)

    now = [1000.0]
    monkeypatch.setattr(probes_mod.time, "monotonic", lambda: now[0])

    d1 = probes_mod.read_sfp_dom("eth0")
    assert d1.present is False
    # Running as root skips fallback sudo -n ethtool -m
    assert cmds_seen == [["ethtool", "-m", "eth0"]]

    # Still cached at +30s (negative copper-NIC TTL = 120s)
    now[0] = 1030.0
    d2 = probes_mod.read_sfp_dom("eth0")
    assert d2.present is False
    assert len(cmds_seen) == 1

    # Expired after 121s -> probes again
    now[0] = 1121.0
    probes_mod.read_sfp_dom("eth0")
    assert len(cmds_seen) == 2

    probes_mod.invalidate_sfp_dom_cache()
    probes_mod.read_sfp_dom("eth0")
    assert len(cmds_seen) == 3


def test_audit_single_connection_portal_state_and_indexes(tmp_path):
    db_path = tmp_path / "p2_audit.db"
    store = AuditStore(db_path=db_path)
    SyncManager(db_path=db_path, settings_path=tmp_path / "sync.json")

    # Verify secondary indexes exist in SQLite
    with sqlite3.connect(str(db_path)) as conn:
        wp_idx = {r[1] for r in conn.execute("PRAGMA index_list('wall_ports')").fetchall()}
        sq_idx = {r[1] for r in conn.execute("PRAGMA index_list('sync_queue')").fetchall()}
    assert "idx_wall_ports_job_id" in wp_idx
    assert "idx_sync_queue_status_attempts" in sq_idx

    # Verify build_portal_state opens only 1 SQLite connection
    orig_connect = store._connect
    conn_calls = 0

    def counting_connect():
        nonlocal conn_calls
        conn_calls += 1
        return orig_connect()

    store._connect = counting_connect  # type: ignore[method-assign]
    portal = store.build_portal_state(port=8080, eth_ip="192.0.2.10", pcap_dict={}, wifi_iface="wlan0")
    assert conn_calls == 1
    assert portal.job_name
    assert len(portal.jobs) >= 1


def test_burnin_streaming_csv_chunks_and_endpoint(tmp_path):
    csv_file = tmp_path / "burnin_test.csv"
    mon = BurnInMonitor(csv_path=csv_file)
    mon._init_csv_file()
    mon.record_tick(True, 1000, 0, 1.2, elapsed_s=0)
    mon.record_tick(True, 1000, 2, 3.4, elapsed_s=2)

    streamed = b"".join(mon.iter_csv_chunks(chunk_size=64)).decode("utf-8")
    assert streamed == mon.export_csv()
    assert "SAMPLE" in streamed and "CRC_SPIKE" in streamed

    # Fallback ring-buffer streaming when CSV file is absent
    csv_file.unlink()
    streamed_fb = b"".join(mon.iter_csv_chunks(chunk_size=32)).decode("utf-8")
    assert streamed_fb == mon.export_csv()

    with TestClient(app) as client:
        r = client.get("/api/diag/burnin/export.csv")
        assert r.status_code == 200
        assert "text/csv" in r.headers.get("content-type", "")


def test_mobile_summary_reuses_latest_snapshot(monkeypatch):
    with TestClient(app) as client:
        from app.main import runtime
        called = {"count": 0}
        orig_collect = runtime.collect_snapshot

        async def wrapped_collect(*args, **kwargs):
            called["count"] += 1
            return await orig_collect(*args, **kwargs)

        # Ensure latest_snapshot already has a timestamp
        assert runtime.latest_snapshot.timestamp
        monkeypatch.setattr(runtime, "collect_snapshot", wrapped_collect)
        res = client.get("/api/mobile/summary")
        assert res.status_code == 200
        assert called["count"] == 0


def test_frontend_p2_render_guards_and_canvas_dirty_checks():
    diag_js = (BASE_DIR / "static" / "js" / "views_diag.js").read_text(encoding="utf-8")
    core_js = (BASE_DIR / "static" / "js" / "views_core.js").read_text(encoding="utf-8")
    pt_js = (BASE_DIR / "static" / "js" / "views_pentest_serial.js").read_text(encoding="utf-8")
    mob_js = (BASE_DIR / "static" / "mobile.js").read_text(encoding="utf-8")
    state_js = (BASE_DIR / "static" / "js" / "state.js").read_text(encoding="utf-8")

    for key in (
        "hasChanged('trace-tbody'",
        "hasChanged('for-dhcp-tbody'",
        "hasChanged('vlan-preset-chips'",
        "hasChanged('vlan-probe-tbody'",
        "hasChanged('canvas:ping-canvas'",
        "hasChanged('canvas:burnin-canvas'",
        "hasChanged('canvas:wifi-chan-canvas'",
        "hasChanged('canvas:wifi-walk-canvas'",
        "if (tab === 'ping')",
        "if (S.secTab === 'grade')",
        "if (S.secTab === 'forensics')",
    ):
        assert key in diag_js

    for key in (
        "hasChanged('tdr-scale-labels'",
        "hasChanged('sw-meta'",
        "if (S.linkActiveTab === 'wiremap')",
        "H.renderActiveView(S.latestSnap);",
    ):
        assert key in core_js

    for view_id in ("if (S.currentView === 'pt-hub')", "if (S.currentView === 'pt-recon')", "if (S.currentView === 'pt-sniff')"):
        assert view_id in pt_js

    assert "__lastDropsHtml" in mob_js and "__lastDriftHtml" in mob_js
    assert "H.renderActiveView(S.latestSnap)" in state_js
