import asyncio
import io
import os
import re
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import auth as auth_mod
from app import updater as upd_mod
from app.audit import AuditStore, _csv_safe
from app.auth import LanAuthManager, SESSION_COOKIE_NAME
from app.burnin import BurnInMonitor
from app.dot1x import _validate_ca_cert_path, _validate_eap_cred
from app.host_inspect import _validate_inspect_target
from app.main import app, runtime
from app.net_config import validate_outbound_url
from app.nic_tap import validate_eth_iface
from app.pentest_recon import validate_recon_target
from app.printer import _ascii_safe
from app.serial_console import validate_serial_port
from app.service_discovery import parse_ssdp_response
from app.snmp_client import decode_snmp_v3_response, encode_snmp_v3_request, SnmpSwitchManager
from app.sync_client import _parse_positive_int_id
from app.system_ctrl import _redact_log_text, _redact_secrets
from app.version import DEFAULT_GITHUB_REPO, get_github_repo
from app.vlan_probe import _IFACE_RE, MAX_VLAN_PROBE_CANDIDATES, VlanTrunkProber

BASE_DIR = Path(__file__).resolve().parent.parent


def _fake_req(host="127.0.0.1", port=54321, headers=None, cookies=None, query=None, method="GET"):
    return SimpleNamespace(
        client=SimpleNamespace(host=host, port=port),
        headers=headers or {},
        cookies=cookies or {},
        query_params=query or {},
        method=method,
        url=SimpleNamespace(path="/api/snapshot"),
    )


def test_dns_rebinding_and_forwarding_headers_blocked():
    mgr = LanAuthManager()
    mgr.pin = "654321"
    mgr.allow_unauth_lan = False

    # Valid direct loopback
    assert mgr.is_trusted_local(_fake_req(host="127.0.0.1", headers={"host": "127.0.0.1:8080"})) is True
    assert mgr.is_trusted_local(_fake_req(host="127.0.0.1", headers={"host": "localhost:8080"})) is True
    # DNS rebinding attacker domain pointing at 127.0.0.1:8080
    assert mgr.is_trusted_local(_fake_req(host="127.0.0.1", headers={"host": "evil.example:8080"})) is False
    assert mgr.is_trusted_local(_fake_req(host="127.0.0.1", headers={"host": "jacktrace.example.com"})) is False
    # Extra proxy headers force untrusted
    for hdr in ("x-real-ip", "x-forwarded-host", "x-forwarded-proto", "cf-connecting-ip"):
        assert mgr.is_trusted_local(_fake_req(host="127.0.0.1", headers={"host": "127.0.0.1:8080", hdr: "1.2.3.4"})) is False


def test_csrf_origin_and_sec_fetch_site_rejected():
    with TestClient(app) as client:
        r_cross = client.post(
            "/api/auth/logout",
            headers={"Origin": "https://evil.example", "Host": "testserver"},
        )
        assert r_cross.status_code == 403

        r_null = client.post(
            "/api/auth/logout",
            headers={"Origin": "null", "Host": "testserver"},
        )
        assert r_null.status_code == 403

        r_sfs = client.post(
            "/api/auth/logout",
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert r_sfs.status_code == 403

        # Same-origin succeeds
        r_ok = client.post(
            "/api/auth/logout",
            headers={"Origin": "http://testserver", "Host": "testserver"},
        )
        assert r_ok.status_code == 200


def test_ws_serial_enforces_tailcat_loopback_auth(monkeypatch):
    with TestClient(app) as client:
        monkeypatch.setattr(runtime, "active_tailcat_web_pid", lambda: 4242)
        monkeypatch.setattr(auth_mod, "_is_tailcat_loopback_peer", lambda pid, cport, wport: True)
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/serial"):
                pass


def test_session_expiry_revocation_global_ratelimit_and_remote_pin_hidden():
    mgr = LanAuthManager()
    mgr.pin = "654321"
    mgr.allow_unauth_lan = False

    # Short TTL expires cleanly
    expired_tok = mgr.issue_session_cookie(ttl_sec=60)
    nonce, exp_s, sig = expired_tok.split(".")
    assert mgr.verify_session_cookie(expired_tok) is True
    mgr.revoke_session_cookie(expired_tok)
    assert mgr.verify_session_cookie(expired_tok) is False

    # Tampered expiry fails HMAC
    assert mgr.verify_session_cookie(f"{nonce}.{int(exp_s) + 9999}.{sig}") is False

    # Global rate limit across 30+ unique IPs
    for i in range(30):
        assert mgr.verify_pin("000000", f"192.0.2.{i + 1}") is False
    with pytest.raises(PermissionError):
        mgr.verify_pin("654321", "198.51.100.99")

    # Remote authenticated cookie must NOT receive plaintext PIN from /api/auth/status
    with TestClient(app, client=("192.0.2.50", 54321)) as remote:
        r_login = remote.post("/api/auth/login", json={"pin": runtime.auth_mgr.pin})
        assert r_login.status_code == 200
        cookie = r_login.cookies.get(SESSION_COOKIE_NAME)
        assert cookie
        r_st = remote.get("/api/auth/status")
        assert r_st.status_code == 200
        assert r_st.json()["authenticated"] is True
        assert r_st.json()["pin"] is None
        # Logout revokes session server-side
        remote.post("/api/auth/logout")
        assert runtime.auth_mgr.verify_session_cookie(cookie) is False


def test_docs_disabled_and_security_headers_present():
    with TestClient(app) as client:
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404

        r_home = client.get("/")
        assert r_home.status_code == 200
        assert "script-src 'self'" in r_home.headers.get("Content-Security-Policy", "")
        assert r_home.headers.get("X-Content-Type-Options") == "nosniff"
        assert r_home.headers.get("X-Frame-Options") == "SAMEORIGIN"
        assert r_home.headers.get("Referrer-Policy") == "no-referrer"

        r_api = client.get("/api/auth/status")
        assert r_api.headers.get("Cache-Control") == "no-store"


def test_portal_token_cookie_exchange():
    with TestClient(app, client=("192.0.2.60", 54321)) as remote:
        assert remote.post("/api/auth/portal", json={"token": "wrong"}).status_code == 401
        r_ok = remote.post("/api/auth/portal", json={"token": runtime.auth_mgr.portal_token})
        assert r_ok.status_code == 200
        r_sum = remote.get("/api/mobile/summary")
        assert r_sum.status_code == 200


def test_updater_hardening_and_repo_regex(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("NETTESTER_UPDATE_REPO", "owner/..")
    assert get_github_repo() == DEFAULT_GITHUB_REPO
    monkeypatch.setenv("NETTESTER_UPDATE_REPO", "../evil")
    assert get_github_repo() == DEFAULT_GITHUB_REPO

    for bad_name in ("../evil.tar.gz", "/etc/pwn.tar.gz", "sub/a.tar.gz", "a.zip", "a..b.tar.gz"):
        with pytest.raises(ValueError):
            upd_mod.validate_asset_name(bad_name)
    assert upd_mod.validate_asset_name("jacktrace-v2.2.0.tar.gz") == "jacktrace-v2.2.0.tar.gz"

    with pytest.raises(ValueError):
        upd_mod.validate_download_url(
            "https://github.com/attacker/evil/releases/download/v1.0.0/a.tar.gz",
            expected_repo="R-j-walker/jacktrace",
        )
    assert upd_mod.validate_download_url(
        "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/a.tar.gz",
        expected_repo="R-j-walker/jacktrace",
    )

    bad_req = tmp_path / "requirements.txt"
    for bad_line in (
        "--extra-index-url https://evil.example/simple",
        "pkg @ https://evil.example/pkg.whl",
        "git+https://github.com/evil/repo.git",
        "-e ../local",
    ):
        bad_req.write_text(bad_line + "\n", encoding="utf-8")
        with pytest.raises(ValueError):
            upd_mod.validate_requirements_file(bad_req)

    # Oversized tar bomb rejected
    bomb_path = tmp_path / "bomb.tar.gz"
    monkeypatch.setattr(upd_mod, "MAX_EXTRACT_BYTES", 1024)
    with tarfile.open(bomb_path, "w:gz") as tf:
        payload = b"A" * 2048
        info = tarfile.TarInfo("app/main.py")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    with pytest.raises(ValueError, match="size limit"):
        upd_mod.safe_extract_tarball(bomb_path, tmp_path / "out")


def test_interface_and_argument_injection_guards():
    for bad_if in ("-S", "--version", "-i", "eth0.1", "a", "eth" + "0" * 20):
        with pytest.raises(ValueError):
            validate_eth_iface(bad_if)
        assert _IFACE_RE.match(bad_if) is None
    assert validate_eth_iface("eth0") == "eth0"
    assert validate_eth_iface("enp2s0") == "enp2s0"

    # vlan_probe caps observed_vlans
    prober = VlanTrunkProber()
    st = asyncio.run(prober.run_probe("eth0", "02:00:00:00:00:01", list(range(2, 200)), demo_mode=True))
    assert len(st.results) <= MAX_VLAN_PROBE_CANDIDATES


def test_ssrf_netbox_id_and_recon_scope_guards():
    for bad_url in (
        "http://127.0.0.1:8080/api/auth/status",
        "http://localhost:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/",
        "http://0.0.0.0:8080/",
    ):
        with pytest.raises(ValueError):
            validate_outbound_url(bad_url, "Test URL")
    assert validate_outbound_url("http://192.0.2.10:8000/", "NetBox")

    for bad_ip in ("127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "localhost"):
        with pytest.raises(ValueError):
            _validate_inspect_target(bad_ip)

    for bad_id in ("../../users/tokens/1", -1, 0, True, ""):
        with pytest.raises(ValueError):
            _parse_positive_int_id(bad_id, "device")
    assert _parse_positive_int_id(42, "device") == 42
    assert _parse_positive_int_id("99", "interface") == 99

    for bad_tgt in ("127.0.0.1", "127.0.0.0/24", "169.254.0.0/24", "224.0.0.0/24", "0.0.0.0"):
        with pytest.raises(ValueError):
            validate_recon_target(bad_tgt)


def test_snmpv3_downgrade_blocked_and_community_masked(tmp_path: Path):
    eng_id = b"\x80\x00\x00\x09\x03\x01\x02\x03\x04\x05\x06"
    # Encode a valid noAuthNoPriv packet and pass it to decoder expecting authPriv/authNoPriv
    downgraded = encode_snmp_v3_request(
        username="admin",
        oids=["1.3.6.1.2.1.1.5.0"],
        engine_id=eng_id,
        engine_boots=1,
        engine_time=10,
        sec_level="noAuthNoPriv",
        req_id=1234,
    )
    with pytest.raises(ValueError, match="downgraded"):
        decode_snmp_v3_response(downgraded, sec_level="authNoPriv", auth_proto="SHA", auth_pass="secret123")
    with pytest.raises(ValueError, match="downgraded"):
        decode_snmp_v3_response(
            downgraded, sec_level="authPriv", auth_proto="SHA", auth_pass="secret123", priv_pass="priv12345"
        )

    mgr = SnmpSwitchManager(settings_path=tmp_path / "snmp.json")
    st = asyncio.run(mgr.query("192.0.2.2", "SuperSecretComm", "Gi1/0/1", 1, demo_mode=True))
    assert st.community == ""
    assert st.has_community is True
    assert "SuperSecretComm" not in st.sys_descr


def test_printer_escpos_dot1x_serial_ssdp_csv_burnin_and_redaction(tmp_path: Path):
    # ESC/POS control chars stripped
    assert "\x1b" not in _ascii_safe("SW\x1b@\x1dV1-CORE", 32)
    assert "\x1d" not in _ascii_safe("SW\x1b@\x1dV1-CORE", 32)

    # 802.1X control char & CA path traversal checks
    with pytest.raises(ValueError):
        _validate_eap_cred("user\x07name", "ID")
    with pytest.raises(ValueError):
        _validate_ca_cert_path("/etc/ssl/certs/../../etc/shadow")
    assert _validate_ca_cert_path("/etc/ssl/certs/ca-certificates.crt")

    # Serial by-id traversal rejected
    for bad_port in ("/dev/serial/by-id/.", "/dev/serial/by-id/..", "/etc/shadow"):
        with pytest.raises(ValueError):
            validate_serial_port(bad_port)

    # SSDP LOCATION cannot spoof sender IP
    ssdp = "HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://127.0.0.1:8080/evil.xml\r\n\r\n"
    svc = parse_ssdp_response(ssdp, sender_ip="192.0.2.55")
    assert svc is not None and svc.ip == "192.0.2.55"

    # CSV injection handles leading newline / spaces
    assert _csv_safe("\n=CMD|'calc'!A0").startswith("'")
    assert _csv_safe("  =HYPERLINK('http://x')").startswith("'")
    assert _csv_safe("-12.5") == "-12.5"

    # Audit cross-job note update blocked when active_job_only=True
    store = AuditStore(db_path=tmp_path / "audit_sec.db")
    snap = runtime.latest_snapshot.model_copy(deep=True)
    saved_a = store.save_snapshot(snap, custom_label="A" * 100, notes="N" * 300)
    assert len(saved_a.drop_label) == 48
    assert len(saved_a.notes) == 160
    store.switch_or_create_job("Job-B")
    assert store.update_port_notes(saved_a.id, "tampered", active_job_only=True) is False

    # Burn-in CSV iterator does NOT hold _csv_lock across yield
    bi = BurnInMonitor(db_path=tmp_path / "bi.db", csv_path=tmp_path / "bi.csv")
    bi._csv_path.write_text("ts,rtt\n1,2.0\n" * 5000, encoding="utf-8")
    gen = bi.iter_csv_chunks(chunk_size=128)
    first_chunk = next(gen)
    assert first_chunk
    acquired = bi._csv_lock.acquire(blocking=False)
    assert acquired is True
    bi._csv_lock.release()
    gen.close()

    # Log redaction scrubs Tailcat addresses with _ and -, Token/Basic auth, and community strings
    raw_log = (
        "addr=tcAbCdEfGhIjKlMn_OpQrSt-UvWx "
        "Authorization: Token nb_secret_999 Authorization: Basic dXNlcjpwYXNz "
        "X-JackTrace-Pin: 654321 psk=MyWifiSecret community 'PrivComm' "
    )
    scrubbed = _redact_log_text(raw_log)
    for secret in ("tcAbCdEfGhIjKlMn_OpQrSt-UvWx", "nb_secret_999", "dXNlcjpwYXNz", "654321", "MyWifiSecret", "PrivComm"):
        assert secret not in scrubbed

    redacted_snap = _redact_secrets({"snmp": {"community": "PrivComm"}, "ok": 1})
    assert redacted_snap["snmp"]["community"] == "***REDACTED***"


def test_wired_ui_toggle_and_frontend_csp_hygiene():
    with TestClient(app) as client:
        r_on = client.post("/api/system/wired-ui", json={"allow": True})
        assert r_on.status_code == 200
        assert r_on.json()["system"]["wired_ui_allowed"] is True
        r_off = client.post("/api/system/wired-ui", json={"allow": False})
        assert r_off.status_code == 200
        assert r_off.json()["system"]["wired_ui_allowed"] is False

    # Confirm zero inline event handlers in main UI HTML and JS modules
    for path in [BASE_DIR / "static" / "index.html", *(BASE_DIR / "static" / "js").glob("*.js")]:
        txt = path.read_text(encoding="utf-8")
        hits = re.findall(r'\bon(?:click|change|input|keydown|keyup|submit)=', txt)
        assert not hits, f"Found inline handler(s) in {path.name}: {hits}"

    app_js = (BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")
    assert "Object.assign(Object.create(null)" in app_js
    assert "Object.assign(window" not in app_js
