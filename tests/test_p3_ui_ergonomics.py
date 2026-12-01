from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (BASE_DIR / rel).read_text(encoding="utf-8")


def test_p3_semantic_theme_tokens_and_sunlight_rules():
    css = _read("static/style.css")
    state_js = _read("static/js/state.js")
    views_diag = _read("static/js/views_diag.js")
    views_audit = _read("static/js/views_audit_sys.js")
    views_core = _read("static/js/views_core.js")

    for tok in (
        "--bg-canvas:",
        "--border-subtle:",
        "--focus-ring:",
        "--chart-grid:",
        "--chart-trace:",
        "--wm-box-bg:",
        "--wm-box-text:",
        ":focus-visible {",
    ):
        assert tok in css, f"Missing semantic CSS token/rule: {tok}"

    for sun_sel in (
        "body.sunlight-mode .grade-banner",
        "body.sunlight-mode .speed-thru-card",
        "body.sunlight-mode .kb-display",
        "body.sunlight-mode .cmdp-box",
        "body.sunlight-mode .faceplate-panel",
        "body.sunlight-mode .rj-cell.sfp-bay",
        "body.sunlight-mode .qr-title",
        "body.sunlight-mode #confirm-msg",
        "body.sunlight-mode.pentest-mode .pt-tile",
    ):
        assert sun_sel in css, f"Missing Sunlight parity rule: {sun_sel}"

    assert "export function getChartTheme()" in state_js
    assert "export function fmtDistance(" in state_js
    assert "export function toggleCableUnit()" in state_js
    assert views_diag.count("getChartTheme()") >= 4
    assert "getChartTheme()" in views_core

    # No hardcoded light text on rows in views_diag / views_audit_sys
    for bad in ("color:#fff", "color:#ffffff", "color:#f4f4f5", "color:#f8fafc", "color:#d4d4d8", "color:#e4e4e7"):
        assert bad not in views_diag, f"Hardcoded light color {bad} still in views_diag.js"
        assert bad not in views_audit, f"Hardcoded light color {bad} still in views_audit_sys.js"


def test_p3_kiosk_audit_action_sheet_and_filters():
    html = _read("static/index.html")
    audit_js = _read("static/js/views_audit_sys.js")
    diag_js = _read("static/js/views_diag.js")
    app_js = _read("static/app.js")

    for marker in (
        'id="audit-action-sheet"',
        'id="audit-filter-bar"',
        'id="audit-prog-wrap"',
        'id="audit-page-lbl"',
        'id="aas-btn-golden"',
        'id="scan-filter-bar"',
        'data-action="prevScanPage"',
        'id="btn-scan-sort"',
        'id="btn-wifi-search"',
        'id="btn-wifi-sort"',
    ):
        assert marker in html, f"Missing P3 HTML control: {marker}"

    for fn in (
        "setAuditFilter",
        "openAuditSearch",
        "clearAuditSearch",
        "prevAuditPage",
        "nextAuditPage",
        "openAuditActionSheet",
        "closeAuditActionSheet",
        "auditSheetSetGolden",
        "auditSheetPrint",
        "auditSheetEditNotes",
        "auditSheetDelete",
    ):
        assert fn in audit_js
        assert fn in app_js

    for fn in (
        "prevScanPage",
        "setScanRoleFilter",
        "cycleScanSort",
        "openScanSearch",
        "clearScanSearch",
        "openWifiSearch",
        "clearWifiSearch",
        "cycleWifiSort",
    ):
        assert fn in diag_js
        assert fn in app_js


def test_p3_pocket3_splits_interactive_faceplate_and_rail():
    html = _read("static/index.html")
    css = _read("static/style.css")
    core_js = _read("static/js/views_core.js")
    app_js = _read("static/app.js")

    for marker in (
        'id="rail-autotest"',
        'id="link-split-wrap"',
        'id="btn-cable-unit"',
        'id="tdr-skew-badge"',
        'id="fp-sfp-bank"',
        'id="fp-inspector"',
        'viewBox="0 0 680 184"',
    ):
        assert marker in html, f"Missing Pocket 3 / faceplate HTML marker: {marker}"

    assert "autotest: 'rail-autotest'" in app_js
    assert "selectFaceplatePort" in core_js and "selectFaceplatePort" in app_js
    assert "toggleCableUnit" in app_js
    assert "isWideLinkSplit()" in core_js
    assert "pinsSpec = [" in core_js
    assert "body.app-mode .link-split-wrap" in css


def test_p3_real_input_touch_keyboard_and_escape_cascade():
    html = _read("static/index.html")
    kb_js = _read("static/js/keyboard.js")
    app_js = _read("static/app.js")

    assert '<input type="text" class="kb-display" id="kb-display"' in html
    assert 'data-action="kbMoveCursor"' in html
    assert "export function kbMoveCursor(" in kb_js
    assert "selectionStart" in kb_js
    assert "kbMoveCursor," in app_js

    for modal_id in (
        "confirm-modal",
        "cmd-palette-modal",
        "audit-action-sheet",
        "job-profile-modal",
        "pentest-gate-modal",
        "pdf-modal",
        "host-modal",
        "sys-modal",
        "tools-drawer",
    ):
        assert modal_id in kb_js, f"Escape cascade missing {modal_id}"
