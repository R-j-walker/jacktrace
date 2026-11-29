from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

BASE_DIR = Path(__file__).resolve().parent.parent


def test_phase3_html_structure_and_ids():
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    required_ids = (
        "brand-badge",
        "pill-ws",
        "rail-tools",
        "tools-drawer",
        "live-stage-strip",
        "home-pair-pips",
        "home-ping-spark",
        "home-wifi-bar-fill",
        "home-host-chips",
        "live-inspector",
        "sw-intel-deck",
        "sw-poe-bar-fill",
        "tdr-nvp-cat5e",
        "tdr-nvp-cat6",
        "tdr-nvp-cat6a",
        "speed-deck",
        "spd-history-list",
        "wifi-graph-ap-list",
        "audit-baseline-pill",
        "cmd-palette-modal",
    )
    for elem_id in required_ids:
        assert f'id="{elem_id}"' in html

    # Legacy & Pentest IDs preserved
    for legacy_id in (
        "rail-group-pt",
        "view-pt-hub",
        "view-pt-sniff",
        "pt-sniff-pane-exp",
        "pt-sniff-pane-clear",
        "for-exposure",
        "btn-pcap-cont",
        "view-serial",
        "rail-serial",
        "btn-wm-tdr",
        "pill-bat",
        "btn-kb-keys-toggle",
        "ws-offline-banner",
        "toast-host",
    ):
        assert f'id="{legacy_id}"' in html


def test_phase3_css_classes_and_rules():
    css = (BASE_DIR / "static" / "style.css").read_text(encoding="utf-8")
    for cls in (
        ".brand-badge",
        ".tools-drawer",
        ".live-inspector",
        ".sw-intel-deck",
        ".speed-deck",
        ".drift-badge",
        ".audit-act-btn",
        ".cmdp-overlay",
        ".tdr-stat-pill",
    ):
        assert cls in css

    assert "white-space: normal;" in css
    assert ".tdr-bar-txt" not in css


def test_phase3_js_helpers_present():
    js_parts = [(BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")]
    js_dir = BASE_DIR / "static" / "js"
    if js_dir.is_dir():
        for p in sorted(js_dir.glob("*.js")):
            js_parts.append(p.read_text(encoding="utf-8"))
    app_js = "\n".join(js_parts)
    for sym in (
        "sizeCanvasForDpr",
        "toggleToolsDrawer",
        "copyToClipboard",
        "computeAuditBaseline",
        "openCmdPalette",
        "toggleHighlightWifiAp",
        "speedRunHistory",
        "placedBoxes",
    ):
        assert sym in app_js


def test_index_route_serves_phase3_assets():
    with TestClient(app) as client:
        res = client.get("/")
        assert res.status_code == 200
        assert "style.css?v=6.5" in res.text
        assert 'type="module" src="/static/app.js?v=6.5"' in res.text
        for must_have in ('id="brand-badge"', 'id="cmd-palette-modal"', 'id="rail-group-pt"'):
            assert must_have in res.text
