import asyncio
import re
import zlib
from pathlib import Path

from fastapi.testclient import TestClient

from app.audit import AuditStore
from app.demo_data import build_demo_snapshot
from app.main import app, runtime
from app.models import (
    AuditPortalState,
    BlinkState,
    SavedWallPort,
    SecurityReportState,
    StressTestResult,
    SubnetScanState,
    SystemHealthState,
)
from app.probes import parse_ethtool_output
from app.sync_client import SyncManager


def _extract_pdf_text_streams(pdf_bytes: bytes) -> str:
    """Decompress FlateDecode PDF streams using stdlib zlib for content assertions."""
    chunks = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.DOTALL):
        raw = match.group(1)
        try:
            chunks.append(zlib.decompress(raw).decode("latin-1", errors="ignore"))
        except zlib.error:
            chunks.append(raw.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


def _make_port(drop_label: str) -> SavedWallPort:
    return SavedWallPort(
        id=1,
        job_name="Floor 2 Audit",
        drop_label=drop_label,
        saved_at="2026-12-23 12:00:00",
        verdict="PASS",
        switch_name="IDF1-SW01",
        switch_model="Cisco C9200L-24P-4G",
        switch_ip="192.0.2.10",
        port_id="Gi1/0/5",
        panel_summary="Top row",
        speed_summary="1000M Full",
        poe_summary="802.3at (30W)",
        vlan_summary="V10",
        ip_cidr="192.0.2.45/24",
        gateway_summary="192.0.2.1 (1.2ms)",
        security_grade="A (96)",
    )


def test_sync_flush_queue_concurrent_and_retry_safe(tmp_path: Path):
    mgr = SyncManager(db_path=tmp_path / "sync.db", settings_path=tmp_path / "sync.json")
    mgr.update_config(
        webhook_url="http://192.0.2.50:8080/hook",
        webhook_enabled=True,
        netbox_url="http://192.0.2.51:8000",
        netbox_enabled=True,
    )
    for i in range(4):
        mgr.enqueue_port(_make_port(f"W-{i + 1:02d}"))

    async def _run_concurrent():
        return await asyncio.gather(
            mgr.flush_queue(demo_mode=True),
            mgr.flush_queue(demo_mode=True),
        )

    st1, st2 = asyncio.run(_run_concurrent())
    assert st1.sent_count == 8
    assert st2.sent_count == 8
    assert st2.pending_count == 0
    assert st2.failed_count == 0

    # Verify failing retryable rows are attempted once per flush call (no infinite loop)
    attempts_seen = []

    def _always_fail(row: dict, demo_mode: bool):
        attempts_seen.append(row["id"])
        return False, "Simulated timeout"

    mgr._deliver_row_sync = _always_fail  # type: ignore[method-assign]
    mgr.enqueue_port(_make_port("W-99"))
    st_fail = asyncio.run(mgr.flush_queue(demo_mode=False))
    assert len(attempts_seen) == 2  # webhook + netbox, attempted once each
    assert st_fail.failed_count == 2
    assert "retryable" in st_fail.last_status


def test_pdf_report_includes_notes_footer_and_repeated_headers(tmp_path: Path):
    store = AuditStore(db_path=tmp_path / "audit_pdf.db")
    snap = build_demo_snapshot(
        "healthy_1g",
        blink=BlinkState(),
        stress=StressTestResult(),
        audit=AuditPortalState(),
        system=SystemHealthState(),
    )

    # Save 28 drops to force pagination across at least 2 landscape A4 pages
    for i in range(28):
        note = "Patch panel B port 14 relocated" if i == 0 else ""
        store.save_snapshot(snap, custom_label=f"W-{i + 1:02d}", notes=note)

    pdf_bytes = store.generate_pdf_bytes(SecurityReportState(), SubnetScanState())
    assert pdf_bytes.startswith(b"%PDF")

    page_matches = re.findall(rb"/Type\s*/Page\b(?!s)", pdf_bytes)
    assert len(page_matches) >= 2

    extracted = _extract_pdf_text_streams(pdf_bytes)
    assert r"Note \(W-01\): Patch panel B port 14 relocated" in extracted
    assert "JackTrace Field Audit Report" in extracted
    assert "Page 1/" in extracted
    assert "Page 2/" in extracted
    assert extracted.count("SWITCH HOST & MODEL") >= 2


def test_parse_ethtool_partner_advertised_modes():
    sample = """
Settings for eth0:
\tSupported ports: [ TP ]
\tAdvertised link modes:  10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\t                        1000baseT/Full
\tLink partner advertised link modes:  10000baseT/Full 100baseT/Full 10baseT/Half
\t                                     5000baseT/Full 2500baseT/Full 1000baseT/Full
\t                                     100baseT/Half
\tLink partner advertised pause frame use: Symmetric
\tSpeed: 2500Mb/s
\tDuplex: Full
\tAuto-negotiation: on
\tMDI-X: on (auto)
\tLink detected: yes
"""
    parsed = parse_ethtool_output(sample)
    assert parsed["partner_supports_1g"] is True
    assert parsed["partner_advertised_modes"] == [
        "10M/HD",
        "100M/HD",
        "100M/FD",
        "1G/FD",
        "2.5G/FD",
        "5G/FD",
        "10G/FD",
    ]
    assert parsed["mdix_state"] == "MDI-X"


def test_demo_snapshot_exposes_partner_advertised_modes():
    orig_mode = runtime.demo_mode
    orig_scen = runtime.demo_scenario
    orig_iface = runtime.iface
    try:
        with TestClient(app) as client:
            r = client.post(
                "/api/mode",
                json={"demo_mode": True, "demo_scenario": "healthy_1g", "iface": "eth0"},
            )
            assert r.status_code == 200
            modes = r.json()["link"]["partner_advertised_modes"]
            assert "1G/FD" in modes
            assert "100M/FD" in modes
    finally:
        runtime.demo_mode = orig_mode
        runtime.demo_scenario = orig_scen
        runtime.iface = orig_iface
