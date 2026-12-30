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


def test_ota_tag_replay_requirements_allowlist_and_sha_strict(tmp_path: Path):
    import hashlib
    import json
    from unittest.mock import patch

    # Real requirements.txt must pass strict PEP 508 allowlist
    upd_mod.validate_requirements_file(BASE_DIR / "requirements.txt")

    # Space-less pip flags, --pre, --config-settings, and line continuations rejected
    bad_req = tmp_path / "requirements.txt"
    for bad_line in (
        "-rfoo.txt",
        "-fhttps://evil.example/wheels",
        "-ihttps://evil.example/simple",
        "-e../evil",
        "--pre",
        "--config-settings=foo=bar",
        "fastapi>=0.115.0 \\",
    ):
        bad_req.write_text(bad_line + "\n", encoding="utf-8")
        with pytest.raises(ValueError):
            upd_mod.validate_requirements_file(bad_req)

    # parse_sha256_text rejects missing expected_filename in named checksum file
    digest = "a" * 64
    with pytest.raises(ValueError, match="not found"):
        upd_mod.parse_sha256_text(f"{digest}  jacktrace-v2.0.0.tar.gz\n", "jacktrace-v9.9.9.tar.gz")
    # Single bare digest still works
    assert upd_mod.parse_sha256_text(f"{digest}\n", "jacktrace-v2.2.0.tar.gz") == digest

    # select_best_release rejects tag/asset filename mismatch (downgrade/replay attack)
    replay_releases = [
        {
            "tag_name": "v9.9.9",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "jacktrace-v2.0.0.tar.gz",
                    "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v9.9.9/jacktrace-v2.0.0.tar.gz",
                    "size": 100,
                },
                {
                    "name": "jacktrace-v2.0.0.tar.gz.sha256",
                    "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v9.9.9/jacktrace-v2.0.0.tar.gz.sha256",
                    "size": 64,
                },
            ],
        }
    ]
    assert upd_mod.select_best_release(replay_releases, "2.1.6", require_signature=False) is None

    # _install_sync rejects mismatched asset_name and auto-rolls back on smoke-test version mismatch
    app_dir = tmp_path / "repo"
    (app_dir / "app").mkdir(parents=True)
    (app_dir / "static").mkdir(parents=True)
    (app_dir / "app" / "main.py").write_text("V = 'old'\n", encoding="utf-8")
    (app_dir / "app" / "version.py").write_text('APP_VERSION = "2.1.6"\n', encoding="utf-8")
    (app_dir / "static" / "index.html").write_text("<html/>\n", encoding="utf-8")
    (app_dir / "requirements.txt").write_text("fastapi>=0.115.12,<1.0\n", encoding="utf-8")

    mgr = upd_mod.UpdateManager(app_dir=app_dir, data_dir=tmp_path / "data", current_version="2.1.6", trusted_public_keys=())
    mgr._cached_release = {
        "tag_name": "v2.2.0",
        "version": "2.2.0",
        "asset_name": "jacktrace-v2.0.0.tar.gz",
        "asset_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.0.0.tar.gz",
        "sha256_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.0.0.tar.gz.sha256",
    }
    with patch.object(upd_mod, "detect_install_environment", return_value=("systemd", True, "")):
        ok, msg = asyncio.run(mgr.install_update())
    assert ok is False and "match target version tag" in msg.lower()

    # Build valid tarball for v2.2.0 but make smoke test report downgrade v2.0.0
    tar_path = tmp_path / "jacktrace-v2.2.0.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        for rel, content in {
            "app/main.py": "V = 'new'\n",
            "app/version.py": 'APP_VERSION = "2.2.0"\n',
            "static/index.html": "<html/>\n",
            "requirements.txt": "fastapi>=0.115.12,<1.0\n",
        }.items():
            raw = content.encode("utf-8")
            ti = tarfile.TarInfo(f"jacktrace-v2.2.0/{rel}")
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    tar_sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    mgr._cached_release = {
        "tag_name": "v2.2.0",
        "version": "2.2.0",
        "asset_name": "jacktrace-v2.2.0.tar.gz",
        "asset_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz",
        "sha256_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sha256",
    }
    with (
        patch.object(upd_mod, "detect_install_environment", return_value=("systemd", True, "")),
        patch.object(mgr, "_download_text_sync", return_value=f"{tar_sha}  jacktrace-v2.2.0.tar.gz\n"),
        patch.object(mgr, "_download_file_sync", side_effect=lambda _u, d, progress_cb=None: d.write_bytes(tar_path.read_bytes())),
        patch.object(mgr, "_run_smoke_test", return_value=(True, "2.0.0")),
    ):
        ok_dg, msg_dg = asyncio.run(mgr.install_update())
    assert ok_dg is False
    assert "mismatch/downgrade" in msg_dg.lower()
    assert "old" in (app_dir / "app" / "main.py").read_text(encoding="utf-8")


def test_snmp_init_masks_community_and_preserves_saved(tmp_path: Path):
    import json

    cfg = tmp_path / "snmp.json"
    cfg.write_text(json.dumps({"version": "v2c", "community": "ProdSecretRO"}), encoding="utf-8")
    mgr = SnmpSwitchManager(settings_path=cfg)
    assert mgr.state.community == ""
    assert mgr.state.has_community is True

    # Query without passing community preserves ProdSecretRO instead of overwriting with "public"
    asyncio.run(mgr.query("192.0.2.2", None, "Gi1/0/1", 1, demo_mode=True))
    assert mgr._community == "ProdSecretRO"
    assert mgr.state.community == ""
    assert mgr.state.has_community is True


def test_chunked_body_limit_and_malformed_content_length():
    with TestClient(app) as client:
        # Malformed Content-Length rejected
        r_bad_cl = client.post("/api/auth/logout", content=b"{}", headers={"Content-Length": "abc"})
        assert r_bad_cl.status_code == 400

        # Chunked / missing Content-Length oversized body rejected with 413
        def _big_chunks():
            for _ in range(10):
                yield b"A" * 8192

        r_big = client.post(
            "/api/auth/login",
            content=_big_chunks(),
            headers={"Content-Type": "application/json"},
        )
        assert r_big.status_code == 413


def test_portal_cookie_revocation_rate_limit_and_csp():
    with TestClient(app, client=("192.0.2.88", 54321)) as remote:
        r_ok = remote.post("/api/auth/portal", json={"token": runtime.auth_mgr.portal_token})
        assert r_ok.status_code == 200
        portal_cookie = r_ok.cookies.get(auth_mod.PORTAL_COOKIE_NAME)
        assert portal_cookie and runtime.auth_mgr.verify_portal_cookie(portal_cookie) is True

        # CSP includes base-uri 'none' and form-action 'self'
        csp = r_ok.headers.get("Content-Security-Policy", "")
        assert "base-uri 'none'" in csp
        assert "form-action 'self'" in csp

        # Logout revokes portal cookie server-side
        remote.post("/api/auth/logout")
        assert runtime.auth_mgr.verify_portal_cookie(portal_cookie) is False

    # Repeated bad portal token guesses trigger 429
    mgr = LanAuthManager()
    for _ in range(10):
        assert mgr.verify_portal_token("wrong", "198.51.100.7") is False
    with pytest.raises(PermissionError):
        mgr.verify_portal_token(mgr.portal_token, "198.51.100.7")


def test_ssrf_blocks_ipv4_this_network_and_redacts_pass_psk():
    for bad_url in ("http://0.0.0.1:8080/", "http://0.255.255.254/"):
        with pytest.raises(ValueError):
            validate_outbound_url(bad_url, "Test URL")
    red = _redact_secrets({"v3_auth_pass": "secret1", "wifi_psk": "secret2"})
    assert red["v3_auth_pass"] == "***REDACTED***"
    assert red["wifi_psk"] == "***REDACTED***"


def test_tap_disable_firewall_uses_rt_iface_and_wildcard_rules(monkeypatch):
    from app import system_ctrl as sys_ctrl_mod
    from app.routers import system as sys_router_mod

    fw_calls = []
    monkeypatch.setattr(sys_router_mod, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(sys_router_mod, "apply_wired_ui_firewall", lambda iface, port, allow: (fw_calls.append((iface, port, allow)) or (True, "ok")))

    async def _noop_disable(demo_mode=False):
        runtime.nic_tap.tap.active = False
        return True, "ok"

    async def _fake_snapshot(*_args, **_kwargs):
        return runtime.latest_snapshot

    monkeypatch.setattr(runtime.nic_tap, "disable_tap", _noop_disable)
    monkeypatch.setattr(runtime, "collect_snapshot", _fake_snapshot)
    orig_demo = runtime.demo_mode
    runtime.demo_mode = False
    try:
        with TestClient(app) as client:
            r = client.post("/api/tap/toggle", json={"enable": False, "nic_a": "eth0", "nic_b": "eth1"})
            assert r.status_code == 200
            assert fw_calls and fw_calls[-1][0] == runtime.iface
    finally:
        runtime.demo_mode = orig_demo
        runtime.sniffer.stop()

    # Check apply_wired_ui_firewall emits wildcard set rules
    captured_inputs = []

    def _fake_run(cmd, input=None, **_kw):
        captured_inputs.append(input or "")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(sys_ctrl_mod, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(sys_ctrl_mod.shutil, "which", lambda _n: "/usr/sbin/nft")
    monkeypatch.setattr(sys_ctrl_mod.subprocess, "run", _fake_run)
    ok, _msg = sys_ctrl_mod.apply_wired_ui_firewall("eth0", 8080, allow=False)
    assert ok is True
    assert '"eth*", "en*", "usb*", "br0"' in captured_inputs[0]


def test_tailcat_refuses_root_ssh_without_opt_in(monkeypatch):
    from app import tailcat_mgr as tc_mod

    monkeypatch.setattr(tc_mod.os, "name", "posix")
    monkeypatch.setattr(tc_mod.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(tc_mod, "find_tailcat_binary", lambda: "/usr/local/bin/tailcat")
    monkeypatch.setattr(tc_mod, "find_ssh_authorized_keys_with_owner", lambda: ("/root/.ssh/authorized_keys", 0, 0))
    monkeypatch.delenv("NETTESTER_ALLOW_ROOT_SSH", raising=False)

    mgr = tc_mod.TailcatManager(web_port=8080)
    with pytest.raises(RuntimeError, match="root-owned authorized_keys"):
        asyncio.run(mgr.start("ssh", iface="eth0", demo_mode=False))


def test_infra_frontend_and_ci_security_invariants():
    # ISO build UID leak fix + fatal tailcat hash mismatch
    build_sh = (BASE_DIR / "os-image" / "build.sh").read_text(encoding="utf-8")
    assert "--no-preserve=ownership" in build_sh
    assert "--no-owner --no-group" in build_sh
    assert 'chown -R root:root "${WORK_DIR}/config/includes.chroot"' in build_sh

    hook = (BASE_DIR / "os-image" / "config" / "hooks" / "live" / "01-jacktrace-setup.hook.chroot").read_text(encoding="utf-8")
    assert "chown -R root:root /opt/jacktrace\n" in hook
    assert "--proto '=https' --tlsv1.2" in hook
    assert "exit 1" in hook

    # Chromium policy lockdown
    pol_txt = (BASE_DIR / "os-image" / "config" / "includes.chroot" / "etc" / "chromium" / "policies" / "managed" / "jacktrace.json").read_text(encoding="utf-8")
    assert '"URLBlocklist": ["*"]' in pol_txt
    assert '"AllowFileSelectionDialogs": false' in pol_txt

    # No cage -s VT switching in kiosk units
    for svc in (
        BASE_DIR / "systemd" / "jacktrace-kiosk.service",
        BASE_DIR / "os-image" / "config" / "includes.chroot" / "etc" / "systemd" / "system" / "jacktrace-kiosk.service",
        BASE_DIR / "scripts" / "setup_x86.sh",
    ):
        txt = svc.read_text(encoding="utf-8")
        assert "cage -s" not in txt, f"Found cage -s in {svc.name}"

    # Bare-metal scripts install to /opt/jacktrace and deploy nftables.conf
    for sc in (BASE_DIR / "scripts" / "setup_pi.sh", BASE_DIR / "scripts" / "setup_x86.sh"):
        txt = sc.read_text(encoding="utf-8")
        assert 'INSTALL_DIR="/opt/jacktrace"' in txt
        assert "cat >/etc/nftables.conf" in txt
        assert "--proto '=https' --tlsv1.2" in txt

    # Frontend keyboard scrub & mobile.js no ?token= fallback
    kb_js = (BASE_DIR / "static" / "js" / "keyboard.js").read_text(encoding="utf-8")
    assert "S.kbValue = '';" in kb_js
    assert "inp.type = 'password';" in kb_js

    mob_js = (BASE_DIR / "static" / "mobile.js").read_text(encoding="utf-8")
    assert "/ws/mobile${tokQ}" not in mob_js
    assert "history.replaceState" in mob_js

    # release.yml does not overwrite os-latest before review/signing
    rel_yml = (BASE_DIR / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "timeout-minutes:" in rel_yml
    assert "sha256sum -c" in rel_yml
    assert "gh release upload \"os-latest\"" not in rel_yml

    # build-iso.yml uses immutable os-v* tags only (no os-latest or --clobber)
    iso_yml = (BASE_DIR / ".github" / "workflows" / "build-iso.yml").read_text(encoding="utf-8")
    assert "os-latest" not in iso_yml
    assert "--clobber" not in iso_yml
