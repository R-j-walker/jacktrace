"""Tests for polish & hygiene fixes: audit pagination, richer drop telemetry, PDF appendices, and UI integrity."""

from __future__ import annotations

import pathlib
import re
import sqlite3

from fastapi.testclient import TestClient

from app.audit import AuditStore
from app.demo_data import build_demo_snapshot
from app.main import app, runtime
from app.models import (
    AuditPortalState,
    BlinkState,
    BurnInState,
    DiscoveredHost,
    PentestState,
    ReconAuditState,
    ReconFinding,
    SecurityReportState,
    StressTestResult,
    SubnetScanState,
    SystemHealthState,
)


def _demo_snap(scenario: str = "healthy_1g"):
    return build_demo_snapshot(
        scenario,
        BlinkState(),
        StressTestResult(),
        AuditPortalState(),
        SystemHealthState(),
    )


def _make_rich_demo_snapshot(scenario: str = "healthy_1g", use_iperf: bool = False):
    snap = _demo_snap(scenario)
    if use_iperf:
        snap.diagnostics.speedtest.download_mbps = None
        snap.diagnostics.speedtest.upload_mbps = None
        snap.diagnostics.iperf.tx_mbps = 942.3
        snap.diagnostics.iperf.rx_mbps = 918.7
    else:
        snap.diagnostics.speedtest.download_mbps = 412.4
        snap.diagnostics.speedtest.upload_mbps = 185.0
        snap.diagnostics.speedtest.bufferbloat_grade = "A"
    snap.l3.ipv6_slaac_ok = True
    snap.l3.ntp_ok = True
    snap.l3.ntp_rtt_ms = 14.2
    snap.l3.dhcp_dora_ms = 118.6
    snap.link.sfp_dom.present = True
    snap.link.sfp_dom.rx_power_dbm = -4.8
    snap.link.sfp_dom.status = "OK"
    return snap


def test_audit_pagination_and_search_escape(tmp_path: pathlib.Path):
    store = AuditStore(db_path=tmp_path / "paginated_audit.db")
    snap = _demo_snap("healthy_1g")

    for i in range(1, 36):
        note = "100% uplink_test" if i == 10 else f"Patch panel drop {i}"
        store.save_snapshot(snap, custom_label=f"W-{i:02d}", notes=note)

    portal = store.build_portal_state(port=8080, eth_ip="192.0.2.10", pcap_dict={})
    assert portal.total_saved == 35
    assert len(portal.recent_ports) == 25

    job, total, rows = store.query_ports(limit=500, offset=0)
    assert job == portal.job_name
    assert total == 35
    assert len(rows) == 35
    assert rows[0].drop_label == "W-35"
    assert rows[-1].drop_label == "W-01"

    _j, p_total, p_rows = store.query_ports(limit=10, offset=25)
    assert p_total == 35
    assert len(p_rows) == 10
    assert p_rows[0].drop_label == "W-10"

    # SQL wildcard characters % and _ must be treated literally
    _j2, s_total, s_rows = store.query_ports(search="100% uplink_test", limit=50)
    assert s_total == 1
    assert [r.drop_label for r in s_rows] == ["W-10"]

    _j3, w_total, _w_rows = store.query_ports(search="%", limit=50)
    assert w_total == 1


def test_audit_and_mobile_ports_endpoints_and_portal_auth(tmp_path: pathlib.Path):
    orig_store = runtime.audit_store
    runtime.audit_store = AuditStore(db_path=tmp_path / "api_ports.db")
    try:
        snap = _demo_snap("healthy_1g")
        for i in range(1, 36):
            runtime.audit_store.save_snapshot(snap, custom_label=f"D-{i:02d}", notes=f"Rack note {i}")

        with TestClient(app) as local_client:
            r = local_client.get("/api/audit/ports?limit=100")
            assert r.status_code == 200
            body = r.json()
            assert body["total"] == 35
            assert len(body["ports"]) == 35

            r_q = local_client.get("/api/audit/ports?q=D-05")
            assert r_q.status_code == 200
            assert r_q.json()["total"] == 1
            assert r_q.json()["ports"][0]["drop_label"] == "D-05"

            r_mob = local_client.get("/api/mobile/ports?limit=50")
            assert r_mob.status_code == 200
            assert r_mob.json()["total"] == 35
            assert len(r_mob.json()["ports"]) == 35

        # Non-local client: denied without portal token, allowed with QR portal token
        remote_client = TestClient(app, client=("192.0.2.55", 50123))
        assert remote_client.get("/api/mobile/ports").status_code == 401
        r_tok = remote_client.get(f"/api/mobile/ports?token={runtime.auth_mgr.portal_token}")
        assert r_tok.status_code == 200
        assert r_tok.json()["total"] == 35
    finally:
        runtime.audit_store = orig_store


def test_rich_audit_drop_fields_migration_and_csv(tmp_path: pathlib.Path):
    db_path = tmp_path / "legacy_audit.db"
    # Create legacy table without throughput_summary / l3_extras
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE meta_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
            """
        )
        conn.execute(
            """
            CREATE TABLE audit_jobs (
                name TEXT PRIMARY KEY,
                prefix TEXT NOT NULL DEFAULT 'W',
                next_drop INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE wall_ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_name TEXT NOT NULL,
                drop_label TEXT NOT NULL,
                saved_at TEXT NOT NULL,
                verdict TEXT NOT NULL,
                switch_name TEXT NOT NULL,
                switch_model TEXT NOT NULL,
                switch_ip TEXT NOT NULL,
                port_id TEXT NOT NULL,
                panel_summary TEXT NOT NULL,
                speed_summary TEXT NOT NULL,
                poe_summary TEXT NOT NULL,
                vlan_summary TEXT NOT NULL,
                ip_cidr TEXT NOT NULL,
                gateway_summary TEXT NOT NULL,
                security_grade TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT ''
            );
            """
        )
        conn.execute("INSERT INTO meta_kv VALUES ('job_name', 'Legacy Job')")
        conn.execute("INSERT INTO meta_kv VALUES ('next_drop', '2')")
        conn.execute("INSERT INTO audit_jobs VALUES ('Legacy Job', 'W', 2, '2025-01-01 00:00:00')")
        conn.execute(
            """
            INSERT INTO wall_ports (
                job_name, drop_label, saved_at, verdict, switch_name, switch_model,
                switch_ip, port_id, panel_summary, speed_summary, poe_summary,
                vlan_summary, ip_cidr, gateway_summary, security_grade, notes
            ) VALUES (
                'Legacy Job', 'W-01', '2025-01-01 00:00:00', 'PASS', 'SW1', 'Model',
                '192.0.2.2', '1/1', 'Top', '1000M Full', 'PoE', 'V10',
                '192.0.2.10/24', '192.0.2.1', 'A (95)', 'old drop'
            )
            """
        )
        conn.commit()

    store = AuditStore(db_path=db_path)
    legacy_ports = store.list_all_ports()
    assert len(legacy_ports) == 1
    assert legacy_ports[0].throughput_summary == ""
    assert legacy_ports[0].l3_extras == ""

    wan_port = store.save_snapshot(_make_rich_demo_snapshot(use_iperf=False), custom_label="W-02")
    assert wan_port.throughput_summary == "WAN 412/185M (A)"
    assert "IPv6" in wan_port.l3_extras
    assert "NTP 14ms" in wan_port.l3_extras
    assert "DORA 119ms" in wan_port.l3_extras
    assert "SFP -4.8dBm" in wan_port.l3_extras

    ipf_port = store.save_snapshot(_make_rich_demo_snapshot(use_iperf=True), custom_label="W-03")
    assert ipf_port.throughput_summary == "iPerf 942/919M"

    # CSV export includes new columns and preserves formula neutralization
    store.save_snapshot(_demo_snap("healthy_1g"), custom_label="=EVIL", notes="+calc")
    csv_txt = store.generate_csv_text()
    assert "Throughput,L3 / Optics" in csv_txt
    assert "WAN 412/185M (A)" in csv_txt
    assert "iPerf 942/919M" in csv_txt
    assert "'=EVIL" in csv_txt


def test_pdf_report_with_many_hosts_burnin_and_pentest_appendix(tmp_path: pathlib.Path):
    store = AuditStore(db_path=tmp_path / "pdf_rich.db")
    store.save_snapshot(_make_rich_demo_snapshot(use_iperf=False), custom_label="W-01", notes="IDF1 core drop")

    hosts = [
        DiscoveredHost(
            ip=f"192.0.2.{i}",
            hostname=f"host-{i}.local",
            vendor="Example Corp",
            role="Workstation",
            open_ports=[22, 80],
        )
        for i in range(10, 45)
    ]
    scan = SubnetScanState(subnet="192.0.2.0/24", active_count=len(hosts), hosts=hosts)
    sec = SecurityReportState(grade="B", score=84, summary="Minor findings")
    burnin = BurnInState(
        iface="eth0",
        target="192.0.2.1",
        elapsed_s=3725,
        samples_total=180,
        link_flaps=1,
        crc_delta_total=3,
        loss_percent=0.5,
        avg_rtt_ms=1.8,
        max_rtt_ms=12.4,
        verdict="WARN",
    )
    pentest = PentestState(
        enabled=True,
        recon=ReconAuditState(
            findings=[
                ReconFinding(
                    severity="HIGH",
                    profile="smb_signing",
                    service="SMB",
                    host_ip="192.0.2.20",
                    port=445,
                    title="SMB Signing Disabled",
                    detail="Host allows unsigned SMBv2 sessions (NTLM relay risk).",
                )
            ]
        ),
    )

    pdf_bytes = store.generate_pdf_bytes(sec, scan, burnin=burnin, pentest=pentest)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 2500


def test_frontend_static_integrity():
    root = pathlib.Path(__file__).resolve().parent.parent
    index_html = (root / "static/index.html").read_text(encoding="utf-8")
    mobile_html = (root / "static/mobile.html").read_text(encoding="utf-8")
    app_js = (root / "static/app.js").read_text(encoding="utf-8")
    mobile_js = (root / "static/mobile.js").read_text(encoding="utf-8")
    js_modules = [root / "static/app.js"] + sorted((root / "static/js").glob("*.js"))

    html_ids = set(re.findall(r'\bid="([^"]+)"', index_html))
    dynamic_ids: set[str] = set()
    missing_ids = {}
    version_tags: set[str] = set(re.findall(r'\?v=([0-9]+(?:\.[0-9]+)+)', index_html))

    for jf in js_modules:
        txt = jf.read_text(encoding="utf-8")
        dynamic_ids.update(re.findall(r'\bid=["\']([a-zA-Z0-9_-]+)["\']', txt))
        version_tags.update(re.findall(r'\?v=([0-9]+(?:\.[0-9]+)+)', txt))

    for jf in js_modules:
        txt = jf.read_text(encoding="utf-8")
        refs = set(re.findall(r"""(?:getElementById|\$)\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*\)""", txt))
        miss = sorted(refs - html_ids - dynamic_ids)
        if miss:
            missing_ids[jf.name] = miss

    assert not missing_ids, f"Orphaned DOM ID references found: {missing_ids}"
    assert len(version_tags) == 1, f"Mismatched ES module cache-busting versions: {sorted(version_tags)}"

    # Every data-* action in index.html must be wired in static/app.js
    html_actions = set(
        re.findall(r'data-(?:action|input-action|keydown-action|change-action)="([^"]+)"', index_html)
    )
    unwired = sorted(act for act in html_actions if act not in app_js)
    assert not unwired, f"Unwired HTML data-* actions: {unwired}"

    # Every $('...') ID in static/mobile.js must exist in static/mobile.html
    mob_html_ids = set(re.findall(r'\bid="([^"]+)"', mobile_html))
    mob_refs = set(re.findall(r"""\$\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*\)""", mobile_js))
    mob_missing = sorted(mob_refs - mob_html_ids)
    assert not mob_missing, f"Orphaned mobile DOM IDs: {mob_missing}"
