import asyncio
import re
from pathlib import Path
from unittest.mock import patch

from app.audit import make_qr_data_uri
from app.diagnostics import DiagnosticsManager
from app.main import TesterRuntime as _Runtime
from app.printer import render_label_to_orgbro_x3_frames
from app.serial_console import SerialConsoleManager
from app.sniffer import PassiveL2Sniffer
from app.system_ctrl import invalidate_overlayfs_cache, read_overlayfs_state
from app.wifi_survey import WifiSurveyManager

BASE_DIR = Path(__file__).resolve().parent.parent


def test_make_qr_data_uri_caches_repeated_urls():
    make_qr_data_uri.cache_clear()
    url = "https://192.0.2.50:8443/audit/drop-101"
    uri1 = make_qr_data_uri(url)
    info1 = make_qr_data_uri.cache_info()
    uri2 = make_qr_data_uri(url)
    info2 = make_qr_data_uri.cache_info()

    assert uri1 == uri2
    assert uri1.startswith("data:image/svg+xml;base64,")
    assert info1.misses == 1
    assert info2.hits == 1


def test_orgbro_x3_fast_raster_packing_polarity_and_frames():
    from PIL import Image

    # Bit-for-bit parity check between PIL mode="1" C packing and MSB-first pixel loop
    img = Image.new("L", (16, 4), 255)
    for x in (0, 3, 7, 8, 15):
        img.putpixel((x, 1), 0)
    fast_bytes = img.point(lambda p: 255 if p < 128 else 0, mode="1").tobytes()

    manual = bytearray()
    for yy in range(4):
        row = bytearray(2)
        for xx in range(16):
            if img.getpixel((xx, yy)) < 128:
                row[xx // 8] |= 1 << (7 - (xx % 8))
        manual.extend(row)
    assert fast_bytes == bytes(manual)

    frames = render_label_to_orgbro_x3_frames(
        header="JACKTRACE",
        lines=["DROP: C-01 [PASS]", "SWITCH: sw-core-01"],
        qr_data="C-01|sw-core-01|Gi1/0/1|VLAN 10",
    )
    assert len(frames) >= 4
    assert frames[-1].startswith(b"\x64\x02")
    assert frames[-1].endswith(b"\x9b")
    bitmap_frames = [f for f in frames[2:-1] if f.startswith(b"\x64\x00")]
    assert bitmap_frames
    payload = b"".join(f[5:-5] for f in bitmap_frames)
    assert any(b != 0 for b in payload)
    # Top padding rows should be pure white (all-zero bits when 1bpp packed)
    assert payload[:108] == b"\x00" * 108


def test_diagnostics_start_ping_rapid_restart_preserves_new_run_state():
    async def _run():
        mgr = DiagnosticsManager()
        await mgr.start_ping("192.0.2.1", "eth0", demo_mode=True)
        await asyncio.sleep(0.05)
        await mgr.start_ping("192.0.2.2", "eth0", demo_mode=True)
        await asyncio.sleep(0.05)
        try:
            assert mgr.ping.running is True
            assert mgr.ping.target == "192.0.2.2"
        finally:
            mgr.stop_ping()
            assert mgr.ping.running is False

    asyncio.run(_run())


def test_wifi_walk_rapid_restart_preserves_new_run_state():
    async def _run():
        mgr = WifiSurveyManager()
        await mgr.start_walk("02:11:22:33:44:55", demo_mode=True)
        await asyncio.sleep(0.05)
        await mgr.start_walk("02:11:22:33:44:66", demo_mode=True)
        await asyncio.sleep(0.05)
        try:
            assert mgr.state.walk.running is True
            assert mgr.state.walk.bssid == "02:11:22:33:44:66"
        finally:
            mgr.stop_walk()
            assert mgr.state.walk.running is False

    asyncio.run(_run())


def test_sniffer_memory_bounds_configured():
    sniffer = PassiveL2Sniffer(iface="eth0")
    assert sniffer._bcast_ts.maxlen == 5000
    assert sniffer._mcast_ts.maxlen == 5000


def test_serial_snapshot_can_omit_recent_output():
    mgr = SerialConsoleManager()
    mgr.connect("/dev/ttyUSB0", baud=115200, demo_mode=True)
    try:
        full_snap = mgr.snapshot(demo_mode=True, include_output=True)
        slim_snap = mgr.snapshot(demo_mode=True, include_output=False)
        assert full_snap.connected is True
        assert full_snap.recent_output != ""
        assert slim_snap.connected is True
        assert slim_snap.recent_output == ""
    finally:
        mgr.disconnect()


def test_overlayfs_cache_hit_and_invalidation(monkeypatch):
    from types import SimpleNamespace

    calls = 0

    def fake_run(cmd, **kwargs):
        nonlocal calls
        calls += 1
        return SimpleNamespace(returncode=0, stdout="0\n")

    monkeypatch.setattr("app.system_ctrl.os.name", "posix")
    monkeypatch.setattr(
        "app.system_ctrl.Path.read_text",
        lambda self, *a, **kw: "overlay / overlay rw 0 0\n",
    )
    monkeypatch.setattr("app.system_ctrl.subprocess.run", fake_run)
    invalidate_overlayfs_cache()

    first = read_overlayfs_state()
    second = read_overlayfs_state()
    assert first == (True, True)
    assert second == (True, True)
    assert calls == 1

    invalidate_overlayfs_cache()
    third = read_overlayfs_state()
    assert third == (True, True)
    assert calls == 2

    invalidate_overlayfs_cache()


def test_broadcast_drops_stalled_ws_without_blocking_healthy_clients():
    class HealthyWs:
        def __init__(self):
            self.sent = []

        async def send_text(self, text: str) -> None:
            self.sent.append(text)

    class StalledWs:
        async def send_text(self, text: str) -> None:
            await asyncio.sleep(5.0)

    async def _run():
        from types import SimpleNamespace

        rt = _Runtime()
        good = HealthyWs()
        bad = StalledWs()
        rt.clients.add(good)
        rt.clients.add(bad)

        orig_wait_for = asyncio.wait_for

        async def fast_wait_for(coro, timeout=None):
            return await orig_wait_for(coro, timeout=0.05)

        fake_snap = SimpleNamespace(model_dump_json=lambda: '{"ok":true}')
        with patch("app.main.asyncio.wait_for", side_effect=fast_wait_for):
            await rt.broadcast(fake_snap)

        assert good.sent == ['{"ok":true}']
        assert good in rt.clients
        assert bad not in rt.clients

    asyncio.run(_run())


def test_frontend_phase2_optimizations_present():
    js_parts = [(BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")]
    js_dir = BASE_DIR / "static" / "js"
    if js_dir.is_dir():
        for p in sorted(js_dir.glob("*.js")):
            js_parts.append(p.read_text(encoding="utf-8"))
    app_js = "\n".join(js_parts)
    index_html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    style_css = (BASE_DIR / "static" / "style.css").read_text(encoding="utf-8")

    for sym in (
        "renderActiveView",
        "renderTopbar",
        "hasChanged",
        "setQrSrc",
        "showToast",
        "stripAnsi",
        "disconnectSerialWs",
        "wsRetryDelayMs",
    ):
        assert sym in app_js

    assert "renderSnapshot(s)" in app_js
    assert app_js.count("function renderSnapshot(") == 1

    assert 'id="ws-offline-banner"' in index_html
    assert 'id="toast-host"' in index_html
    assert re.search(r"app\.js\?v=6\.\d+", index_html)
    assert re.search(r"style\.css\?v=6\.\d+", index_html)

    assert "@keyframes pt-pulse" in style_css
    assert ".ws-offline-banner" in style_css
    assert ".jt-toast" in style_css
