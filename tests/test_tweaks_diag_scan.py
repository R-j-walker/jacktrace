import asyncio
import json
import subprocess
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app import diagnostics as diag_mod
from app.audit import AuditStore
from app.diagnostics import (
    DiagnosticsManager,
    _sync_df_ping,
    _sync_single_ping,
    resolve_diag_egress,
)
from app.main import app


BASE_DIR = Path(__file__).resolve().parent.parent


def test_resolve_diag_egress_modes(monkeypatch):
    # Demo mode returns predictable non-binding routes
    mode, iface, ip, bind, err = resolve_diag_egress("eth0", "wlan0", "wifi", "1.1.1.1", demo_mode=True)
    assert (mode, iface, ip, bind, err) == ("wifi", "wlan0", "192.168.0.110", False, "")

    # Live Linux routing checks (mock os.name == "posix")
    monkeypatch.setattr(diag_mod.os, "name", "posix")
    monkeypatch.setattr(diag_mod, "resolve_egress_route", lambda dst: ("wlan0", "192.0.2.55"))
    monkeypatch.setattr(diag_mod, "get_iface_ipv4", lambda ifn: "192.0.2.88" if ifn == "wlan0" else "—")

    # Auto uses kernel route for IPv4 target without force-binding
    mode, iface, ip, bind, err = resolve_diag_egress("eth0", "wlan0", "auto", "8.8.8.8", demo_mode=False)
    assert (mode, iface, ip, bind, err) == ("auto", "wlan0", "192.0.2.55", False, "")

    # Hostname falls back to DNS / 1.1.1.1
    monkeypatch.setattr(diag_mod.socket, "gethostbyname", lambda host: (_ for _ in ()).throw(OSError("no dns")))
    seen_targets = []
    monkeypatch.setattr(
        diag_mod,
        "resolve_egress_route",
        lambda dst: (seen_targets.append(dst) or ("wlan0", "192.0.2.55")),
    )
    mode, iface, ip, bind, err = resolve_diag_egress("eth0", "wlan0", "auto", "example.com", demo_mode=False)
    assert seen_targets == ["1.1.1.1"]
    assert (mode, iface, bind, err) == ("auto", "wlan0", False, "")

    # Explicit wifi binds to wifi iface when it has an IPv4
    mode, iface, ip, bind, err = resolve_diag_egress("eth0", "wlan0", "wifi", "1.1.1.1", demo_mode=False)
    assert (mode, iface, ip, bind, err) == ("wifi", "wlan0", "192.0.2.88", True, "")

    # Explicit eth fails cleanly with error when no IPv4 is assigned
    mode, iface, ip, bind, err = resolve_diag_egress("eth0", "wlan0", "eth", "1.1.1.1", demo_mode=False)
    assert mode == "eth"
    assert iface == "eth0"
    assert ip == "—"
    assert bind is True
    assert err == "No IPv4 on eth0"


def test_sync_ping_and_df_ping_omit_interface_when_empty(monkeypatch):
    monkeypatch.setattr(diag_mod.os, "name", "posix")
    recorded_cmds = []

    def fake_run(cmd, **_kwargs):
        recorded_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=8.4 ms\n",
            stderr="",
        )

    monkeypatch.setattr(diag_mod.subprocess, "run", fake_run)

    rtt_auto = _sync_single_ping("1.1.1.1", "", timeout_s=1.0)
    assert rtt_auto == 8.4
    assert "-I" not in recorded_cmds[-1]

    rtt_bound = _sync_single_ping("1.1.1.1", "wlan0", timeout_s=1.0)
    assert rtt_bound == 8.4
    assert recorded_cmds[-1][:3] == ["ping", "-I", "wlan0"]

    assert _sync_df_ping("1.1.1.1", "", 1472) is True
    assert "-I" not in recorded_cmds[-1]

    assert _sync_df_ping("1.1.1.1", "wlan0", 1472) is True
    assert recorded_cmds[-1][:3] == ["ping", "-I", "wlan0"]


def test_run_traceroute_auto_wifi_and_header_only_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr(diag_mod.os, "name", "posix")
    monkeypatch.setattr(diag_mod, "resolve_egress_route", lambda _ip: ("wlan0", "192.0.2.42"))
    monkeypatch.setattr(diag_mod, "get_iface_ipv4", lambda ifn: "192.0.2.42" if ifn == "wlan0" else "—")

    calls = []

    def fake_run(cmd, **_kwargs):
        calls.append(list(cmd))
        if cmd[0] == "traceroute" and "-i" not in cmd:
            # Simulates header-only stdout failure so tracepath fallback must execute
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="traceroute to 1.1.1.1 (1.1.1.1), 15 hops max, 60 byte packets\n",
                stderr="",
            )
        if cmd[0] == "tracepath":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=" 1?: [LOCALHOST] pmtu 1500\n 1:  192.0.2.1 1.2ms\n 2:  1.1.1.1 9.5ms reached\n",
                stderr="",
            )
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="traceroute to 1.1.1.1 (1.1.1.1), 15 hops max\n 1  192.0.2.1  1.4 ms\n 2  1.1.1.1  10.2 ms\n",
            stderr="",
        )

    monkeypatch.setattr(diag_mod.subprocess, "run", fake_run)
    mgr = DiagnosticsManager(settings_path=tmp_path / "diag.json")

    async def _run():
        # Auto mode omits -i on traceroute and falls back to tracepath on header-only stdout
        st_auto = await mgr.run_traceroute("1.1.1.1", "eth0", demo_mode=False, iface_mode="auto", wifi_iface="wlan0")
        assert st_auto.iface_mode == "auto"
        assert st_auto.egress_iface == "wlan0"
        assert len(st_auto.hops) == 2
        assert "-i" not in calls[0]
        assert calls[1][0] == "tracepath"

        calls.clear()
        # Forced wifi mode binds -i wlan0 and skips tracepath
        st_wifi = await mgr.run_traceroute("1.1.1.1", "eth0", demo_mode=False, iface_mode="wifi", wifi_iface="wlan0")
        assert st_wifi.iface_mode == "wifi"
        assert st_wifi.egress_iface == "wlan0"
        assert "-i" in calls[0] and "wlan0" in calls[0]
        assert len(calls) == 1

    asyncio.run(_run())


def test_reset_for_link_change_keeps_wifi_ping(tmp_path):
    mgr = DiagnosticsManager(settings_path=tmp_path / "diag.json")

    async def _run():
        await mgr.start_ping("1.1.1.1", "eth0", demo_mode=True, iface_mode="wifi", wifi_iface="wlan0")
        assert mgr.ping.running is True
        assert mgr.ping.egress_iface == "wlan0"
        mgr.reset_for_link_change("eth0")
        assert mgr.ping.running is True

        await mgr.start_ping("1.1.1.1", "eth0", demo_mode=True, iface_mode="eth", wifi_iface="wlan0")
        assert mgr.ping.running is True
        mgr.reset_for_link_change("eth0")
        assert mgr.ping.running is False

    asyncio.run(_run())


def test_api_diag_ping_trace_mtu_iface_mode(tmp_path: Path):
    with TestClient(app) as client:
        from app.main import runtime
        runtime.audit_store = AuditStore(db_path=tmp_path / "diag_mode.db")
        client.post("/api/mode", json={"demo_mode": True, "demo_scenario": "healthy_1g"})

        r_ping = client.post("/api/diag/ping/start", json={"target": "1.1.1.1", "iface_mode": "wifi"})
        assert r_ping.status_code == 200
        ping = r_ping.json()["diagnostics"]["ping"]
        assert ping["iface_mode"] == "wifi"
        assert ping["egress_iface"] == runtime.wifi_iface
        assert ping["egress_ip"] == "192.168.0.110"
        client.post("/api/diag/ping/stop")

        r_tr = client.post("/api/diag/traceroute", json={"target": "1.1.1.1", "iface_mode": "wifi"})
        assert r_tr.status_code == 200
        tr = r_tr.json()["diagnostics"]["traceroute"]
        assert tr["iface_mode"] == "wifi"
        assert tr["egress_iface"] == runtime.wifi_iface

        r_mtu = client.post("/api/diag/mtu", json={"target": "1.1.1.1", "iface_mode": "eth"})
        assert r_mtu.status_code == 200
        mtu = r_mtu.json()["diagnostics"]["mtu"]
        assert mtu["iface_mode"] == "eth"
        assert mtu["egress_iface"] == runtime.iface


def test_multistream_speedtest_mocked_keepalive(monkeypatch, tmp_path):
    monkeypatch.setattr(diag_mod.os, "name", "posix")
    monkeypatch.setattr(diag_mod, "resolve_egress_route", lambda _ip: ("wlan0", "192.0.2.15"))
    monkeypatch.setattr(diag_mod, "_sync_single_ping", lambda *_args, **_kwargs: 11.2)
    monkeypatch.setattr(diag_mod, "SPEEDTEST_DL_STREAMS", 3)
    monkeypatch.setattr(diag_mod, "SPEEDTEST_UL_STREAMS", 3)
    monkeypatch.setattr(diag_mod, "SPEEDTEST_DL_DURATION_S", 0.35)
    monkeypatch.setattr(diag_mod, "SPEEDTEST_UL_DURATION_S", 0.35)
    monkeypatch.setattr(diag_mod, "SPEEDTEST_RAMP_S", 0.05)
    monkeypatch.setattr(diag_mod, "SPEEDTEST_DL_CHUNK_BYTES", 2_000_000)

    conn_lock = threading.Lock()
    conn_count = 0
    seen_methods = []
    seen_ul_sizes = []

    class FakeResponse:
        def __init__(self, method: str):
            self.status = 200
            self.will_close = False
            self._method = method
            self._rem = 524_288 if method == "GET" else 0

        def read(self, amt: int = -1) -> bytes:
            if self._method == "POST":
                return b""
            time.sleep(0.015)
            n = 65_536 if amt < 0 else min(amt, 65_536)
            if self._rem <= 0:
                return b""
            take = min(n, self._rem)
            self._rem -= take
            return b"x" * take

    class FakeBoundHTTPSConnection:
        def __init__(self, host, bind_iface=None, source_address=None, timeout=12.0, context=None):
            nonlocal conn_count
            with conn_lock:
                conn_count += 1
            self._last_method = "GET"

        def request(self, method, path, body=None, headers=None):
            self._last_method = method
            with conn_lock:
                seen_methods.append((method, (headers or {}).get("Connection", "")))
                if body is not None:
                    seen_ul_sizes.append(len(body))

        def getresponse(self):
            if self._last_method == "POST":
                time.sleep(0.03)
            return FakeResponse(self._last_method)

        def close(self):
            pass

    monkeypatch.setattr(diag_mod, "BoundHTTPSConnection", FakeBoundHTTPSConnection)
    mgr = DiagnosticsManager(settings_path=tmp_path / "diag.json")

    res = asyncio.run(
        mgr.run_speedtest("eth0", demo_mode=False, iface_mode="auto", wifi_iface="wlan0")
    )
    assert res.running is False
    assert res.egress_iface == "wlan0"
    assert res.download_mbps is not None and res.download_mbps > 0
    assert res.upload_mbps is not None and res.upload_mbps > 0
    assert res.unloaded_ms == 11.2
    assert res.loaded_ms == 11.2
    assert res.bufferbloat_grade == "A+"
    assert conn_count >= 6  # 3 DL streams + 3 UL streams
    assert any(m == "GET" and c == "keep-alive" for m, c in seen_methods)
    assert any(m == "POST" and c == "keep-alive" for m, c in seen_methods)
    assert seen_ul_sizes and all(sz == 2_000_000 or sz == 5_000_000 or sz == 500_000 for sz in seen_ul_sizes)


def test_frontend_egress_bars_and_dynamic_scan_markup():
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    css = (BASE_DIR / "static" / "style.css").read_text(encoding="utf-8")
    state_js = (BASE_DIR / "static" / "js" / "state.js").read_text(encoding="utf-8")
    diag_js = (BASE_DIR / "static" / "js" / "views_diag.js").read_text(encoding="utf-8")
    app_js = (BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")

    for elem_id in (
        "ping-iface-chips",
        "btn-ping-eth",
        "btn-ping-wifi",
        "ping-egress-pill",
        "trace-iface-chips",
        "btn-trace-eth",
        "btn-trace-wifi",
        "trace-egress-pill",
        "btn-spd-wifi",
        "scan-table-card",
        "scan-table-wrap",
    ):
        assert f'id="{elem_id}"' in html

    assert ".diag-egress-bar" in css
    assert ".scan-table-wrap" in css
    assert "scan-table-wrap" in state_js
    assert "pingIfaceMode" in state_js and "traceIfaceMode" in state_js
    assert "selectPingIface" in diag_js and "selectTraceIface" in diag_js
    assert "selectPingIface" in app_js and "selectTraceIface" in app_js
