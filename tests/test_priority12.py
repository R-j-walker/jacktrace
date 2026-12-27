import asyncio
from pathlib import Path
from types import SimpleNamespace

from app.main import TesterRuntime
from app.pentest_recon import parse_proc_arp


def test_parse_proc_arp_filters_incomplete_zeros_and_cidr():
    sample = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.0.2.254      0x1         0x2         02:aa:bb:cc:dd:ee     *        eth0\n"
        "192.0.2.15       0x1         0x0         00:00:00:00:00:00     *        eth0\n"
        "192.0.2.10       0x1         0x2         00:00:00:00:00:00     *        eth0\n"
        "192.0.2.5        0x1         0x2         02:11:22:33:44:55     *        eth0\n"
        "192.0.2.254      0x1         0x2         02:aa:bb:cc:dd:ee     *        eth0\n"
        "198.51.100.9     0x1         0x2         02:99:88:77:66:55     *        eth1\n"
    )
    ips = parse_proc_arp(sample, "192.0.2.0/24")
    assert ips == ["192.0.2.5", "192.0.2.254"]
    assert parse_proc_arp(sample, "invalid-cidr") == []


def test_broadcast_deduplicates_unchanged_snapshots_and_honors_force():
    class _FakeWs:
        def __init__(self):
            self.sent = []

        async def send_text(self, payload: str) -> None:
            self.sent.append(payload)

    async def _run():
        rt = TesterRuntime()
        ws = _FakeWs()
        rt.clients.add(ws)

        s1 = SimpleNamespace(model_dump_json=lambda: '{"timestamp":"10:00:00","val":1}')
        s2_same = SimpleNamespace(model_dump_json=lambda: '{"timestamp":"10:00:02","val":1}')
        s3_changed = SimpleNamespace(model_dump_json=lambda: '{"timestamp":"10:00:04","val":2}')

        await rt.broadcast(s1)
        assert len(ws.sent) == 1

        # Only timestamp changed within 10s -> skipped
        await rt.broadcast(s2_same)
        assert len(ws.sent) == 1

        # force=True bypasses dedup
        await rt.broadcast(s2_same, force=True)
        assert len(ws.sent) == 2

        # Meaningful payload change -> sent immediately
        await rt.broadcast(s3_changed)
        assert len(ws.sent) == 3

        # New client set -> sent immediately
        ws2 = _FakeWs()
        rt.clients.add(ws2)
        await rt.broadcast(s3_changed)
        assert len(ws.sent) == 4
        assert len(ws2.sent) == 1

    asyncio.run(_run())


def test_collect_snapshot_runs_concurrently_and_invalidates_cache_on_trigger_push():
    async def _run():
        rt = TesterRuntime()
        rt.demo_mode = False
        sync_calls = 0
        serial_calls = 0

        orig_sync_snap = rt.sync_mgr.snapshot
        orig_serial_snap = rt.serial_mgr.snapshot

        def tracked_sync():
            nonlocal sync_calls
            sync_calls += 1
            return orig_sync_snap()

        def tracked_serial(*args, **kwargs):
            nonlocal serial_calls
            serial_calls += 1
            return orig_serial_snap(*args, **kwargs)

        rt.sync_mgr.snapshot = tracked_sync
        rt.serial_mgr.snapshot = tracked_serial
        rt._last_sync_poll_ts = 0.0
        rt._last_serial_poll_ts = 0.0

        await rt._get_sync_state()
        await rt._get_sync_state()
        assert sync_calls == 1

        await rt._get_serial_state()
        await rt._get_serial_state()
        assert serial_calls == 1

        rt.trigger_push()
        await rt._get_sync_state()
        await rt._get_serial_state()
        assert sync_calls == 2
        assert serial_calls == 2

    asyncio.run(_run())


def test_priority2_css_tokens_sunlight_and_live_ergonomics():
    base = Path(__file__).resolve().parent.parent
    css = (base / "static" / "style.css").read_text(encoding="utf-8")
    assert ":root {" in css
    assert "--bg-card:" in css
    assert "--text:" in css
    assert "body.sunlight-mode {" in css
    assert ".live-fault-banner {" in css
    assert ".tile-act-pill {" in css

    html = (base / "static" / "index.html").read_text(encoding="utf-8")
    for marker in ('id="pill-theme"', 'id="btn-sys-theme"', 'id="live-fault-banner"', 'data-action="quickHomeAction"'):
        assert marker in html

    state_js = (base / "static" / "js" / "state.js").read_text(encoding="utf-8")
    assert "applyThemeMode" in state_js
    assert "toggleThemeMode" in state_js

    core_js = (base / "static" / "js" / "views_core.js").read_text(encoding="utf-8")
    assert "openLiveFaultAction" in core_js
    assert "quickHomeAction" in core_js

    audit_js = (base / "static" / "js" / "views_audit_sys.js").read_text(encoding="utf-8")
    pentest_js = (base / "static" / "js" / "views_pentest_serial.js").read_text(encoding="utf-8")
    assert audit_js.count("hasChanged(") >= 8
    assert pentest_js.count("hasChanged(") >= 6
