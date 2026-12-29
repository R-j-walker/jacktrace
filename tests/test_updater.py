import asyncio
import hashlib
import io
import json
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app import main as app_main
from app.updater import (
    UpdateManager,
    parse_sha256_text,
    safe_extract_tarball,
    select_best_release,
    validate_download_url,
    verify_file_sha256,
)
from app.version import (
    APP_VERSION,
    is_newer_version,
    is_prerelease_version,
    normalize_version,
    parse_semver,
)


def _build_release_tarball(
    dest_path: Path,
    root_folder: str,
    files: dict[str, str],
    extra_members: list[tuple[tarfile.TarInfo, bytes | None]] | None = None,
) -> str:
    with tarfile.open(dest_path, "w:gz") as tf:
        for rel_path, content in files.items():
            full = f"{root_folder}/{rel_path}" if root_folder else rel_path
            raw = content.encode("utf-8")
            ti = tarfile.TarInfo(name=full)
            ti.size = len(raw)
            ti.mode = 0o755 if rel_path.endswith(".sh") else 0o644
            tf.addfile(ti, io.BytesIO(raw))
        if extra_members:
            for ti, raw in extra_members:
                if raw is not None:
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))
                else:
                    tf.addfile(ti)
    return hashlib.sha256(dest_path.read_bytes()).hexdigest()


def _make_fake_app(app_dir: Path, version: str = "2.1.0", req_text: str = "fastapi>=0.110.0\n") -> None:
    (app_dir / "app").mkdir(parents=True, exist_ok=True)
    (app_dir / "static").mkdir(parents=True, exist_ok=True)
    (app_dir / "scripts").mkdir(parents=True, exist_ok=True)
    (app_dir / "data").mkdir(parents=True, exist_ok=True)
    (app_dir / "app" / "__init__.py").write_text("", encoding="utf-8")
    (app_dir / "app" / "version.py").write_text(f'APP_VERSION = "{version}"\n', encoding="utf-8")
    (app_dir / "app" / "main.py").write_text("MARKER = 'v_old'\n", encoding="utf-8")
    (app_dir / "static" / "index.html").write_text(f"<html>{version}</html>\n", encoding="utf-8")
    (app_dir / "scripts" / "helper.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (app_dir / "requirements.txt").write_text(req_text, encoding="utf-8")
    (app_dir / "data" / "audit.db").write_text("USER_DATA_KEEP_ME", encoding="utf-8")


# ==================== SEMVER & RELEASE FILTERING ====================

def test_semver_parsing_and_comparison():
    assert normalize_version("v2.1.0") == "2.1.0"
    assert normalize_version("2.1.0-rc.1") == "2.1.0-rc.1"

    assert parse_semver("os-latest") is None
    assert parse_semver("os-v2.5.0") is None
    assert parse_semver("nightly") is None
    assert parse_semver("v2.1.0") is not None
    assert parse_semver("2.2.0-rc.1") is not None

    assert is_prerelease_version("v2.2.0-rc.1") is True
    assert is_prerelease_version("v2.2.0") is False

    assert is_newer_version("v2.1.0", "2.0.4") is True
    assert is_newer_version("v2.1.0", "2.1.0") is False
    assert is_newer_version("v2.0.9", "2.1.0") is False
    assert is_newer_version("v2.2.0-rc.1", "2.1.0") is True
    assert is_newer_version("v2.2.0-rc.2", "2.2.0-rc.1") is True
    assert is_newer_version("v2.2.0", "2.2.0-rc.2") is True
    assert is_newer_version("os-latest", "2.1.0") is False


def test_select_best_release_filters_correctly():
    releases = [
        {
            "tag_name": "os-latest",
            "draft": False,
            "prerelease": True,
            "name": "Live ISO",
            "assets": [
                {"name": "jacktrace-os-amd64.iso", "browser_download_url": "https://github.com/a/b/os.iso", "size": 999},
            ],
        },
        {
            "tag_name": "v2.5.0",
            "draft": True,
            "prerelease": False,
            "name": "Draft",
            "assets": [
                {"name": "jacktrace-v2.5.0.tar.gz", "browser_download_url": "https://github.com/a/b/250.tar.gz", "size": 100},
                {"name": "jacktrace-v2.5.0.tar.gz.sha256", "browser_download_url": "https://github.com/a/b/250.sha256", "size": 64},
            ],
        },
        {
            "tag_name": "v2.4.0",
            "draft": False,
            "prerelease": False,
            "name": "Missing checksum",
            "assets": [
                {"name": "jacktrace-v2.4.0.tar.gz", "browser_download_url": "https://github.com/a/b/240.tar.gz", "size": 100},
            ],
        },
        {
            "tag_name": "v2.3.0-rc.1",
            "draft": False,
            "prerelease": True,
            "name": "RC 1",
            "body": "Beta notes",
            "published_at": "2026-12-20T00:00:00Z",
            "html_url": "https://github.com/R-j-walker/jacktrace/releases/tag/v2.3.0-rc.1",
            "assets": [
                {"name": "jacktrace-v2.3.0-rc.1.tar.gz", "browser_download_url": "https://github.com/a/b/230rc1.tar.gz", "size": 2048},
                {"name": "jacktrace-v2.3.0-rc.1.tar.gz.sha256", "browser_download_url": "https://github.com/a/b/230rc1.sha256", "size": 90},
            ],
        },
        {
            "tag_name": "v2.2.0",
            "draft": False,
            "prerelease": False,
            "name": "JackTrace v2.2.0",
            "body": "Stable notes",
            "published_at": "2026-12-19T00:00:00Z",
            "html_url": "https://github.com/R-j-walker/jacktrace/releases/tag/v2.2.0",
            "assets": [
                {"name": "jacktrace-v2.2.0.tar.gz", "browser_download_url": "https://github.com/a/b/220.tar.gz", "size": 4096},
                {"name": "jacktrace-v2.2.0.tar.gz.sha256", "browser_download_url": "https://github.com/a/b/220.sha256", "size": 90},
            ],
        },
    ]

    stable_pick = select_best_release(releases, current_version="2.1.0", include_prereleases=False, require_signature=False)
    assert stable_pick is not None
    assert stable_pick["version"] == "2.2.0"
    assert stable_pick["is_prerelease"] is False

    pre_pick = select_best_release(releases, current_version="2.1.0", include_prereleases=True, require_signature=False)
    assert pre_pick is not None
    assert pre_pick["version"] == "2.3.0-rc.1"
    assert pre_pick["is_prerelease"] is True


# ==================== URL, CHECKSUM & TARBALL SECURITY ====================

def test_validate_download_url_allowlist():
    assert validate_download_url("https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/a.tar.gz")
    assert validate_download_url("https://objects.githubusercontent.com/some/path")
    assert validate_download_url("https://release-assets.githubusercontent.com/some/path")
    with pytest.raises(ValueError):
        validate_download_url("http://github.com/R-j-walker/jacktrace/a.tar.gz")
    with pytest.raises(ValueError):
        validate_download_url("https://evil.example.com/payload.tar.gz")


def test_sha256_parse_and_verify(tmp_path: Path):
    f = tmp_path / "jacktrace-v2.2.0.tar.gz"
    f.write_bytes(b"hello-release-bytes")
    digest = hashlib.sha256(b"hello-release-bytes").hexdigest()
    sha_txt = f"{digest}  jacktrace-v2.2.0.tar.gz\n"
    assert parse_sha256_text(sha_txt, "jacktrace-v2.2.0.tar.gz") == digest
    assert verify_file_sha256(f, digest) is True
    assert verify_file_sha256(f, "0" * 64) is False


def test_safe_extract_tarball_rejects_traversal_and_symlinks(tmp_path: Path):
    good_tar = tmp_path / "good.tar.gz"
    _build_release_tarball(
        good_tar,
        "jacktrace-v2.2.0",
        {"app/main.py": "OK = True\n", "app/version.py": 'APP_VERSION = "2.2.0"\n'},
    )
    root = safe_extract_tarball(good_tar, tmp_path / "out_good")
    assert (root / "app" / "main.py").is_file()

    # Path traversal
    trav_tar = tmp_path / "trav.tar.gz"
    _build_release_tarball(
        trav_tar,
        "jacktrace-v2.2.0",
        {"app/main.py": "OK = True\n"},
        extra_members=[(tarfile.TarInfo(name="../escape.txt"), b"boom")],
    )
    with pytest.raises(ValueError, match="traversal"):
        safe_extract_tarball(trav_tar, tmp_path / "out_trav")

    # Absolute path
    abs_tar = tmp_path / "abs.tar.gz"
    _build_release_tarball(
        abs_tar,
        "jacktrace-v2.2.0",
        {"app/main.py": "OK = True\n"},
        extra_members=[(tarfile.TarInfo(name="/etc/evil"), b"boom")],
    )
    with pytest.raises(ValueError, match="absolute"):
        safe_extract_tarball(abs_tar, tmp_path / "out_abs")

    # Symlink
    sym_info = tarfile.TarInfo(name="jacktrace-v2.2.0/app/link")
    sym_info.type = tarfile.SYMTYPE
    sym_info.linkname = "/etc/passwd"
    sym_tar = tmp_path / "sym.tar.gz"
    _build_release_tarball(
        sym_tar,
        "jacktrace-v2.2.0",
        {"app/main.py": "OK = True\n"},
        extra_members=[(sym_info, None)],
    )
    with pytest.raises(ValueError, match="Unsafe archive entry type"):
        safe_extract_tarball(sym_tar, tmp_path / "out_sym")


# ==================== UPDATE MANAGER CHECK, INSTALL & ROLLBACK ====================

def test_update_manager_check_etag_and_offline(tmp_path: Path):
    app_dir = tmp_path / "repo"
    _make_fake_app(app_dir, version="2.1.0")
    mgr = UpdateManager(app_dir=app_dir, data_dir=app_dir / "data", current_version="2.1.0", trusted_public_keys=())

    releases_payload = [
        {
            "tag_name": "v2.2.0",
            "draft": False,
            "prerelease": False,
            "name": "JackTrace v2.2.0",
            "body": "- Better diagnostics",
            "published_at": "2026-12-22T12:00:00Z",
            "html_url": "https://github.com/R-j-walker/jacktrace/releases/tag/v2.2.0",
            "assets": [
                {
                    "name": "jacktrace-v2.2.0.tar.gz",
                    "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz",
                    "size": 1234,
                },
                {
                    "name": "jacktrace-v2.2.0.tar.gz.sha256",
                    "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sha256",
                    "size": 90,
                },
            ],
        }
    ]

    with patch.object(mgr, "_fetch_releases_sync", return_value=("200", '"etag-1"', releases_payload, "")):
        st = asyncio.run(mgr.check_for_updates(force=False))
    assert st.update_available is True
    assert st.latest_version == "2.2.0"
    assert st.error == ""
    assert mgr.settings_path.is_file()

    # 304 preserves cached release
    with patch.object(mgr, "_fetch_releases_sync", return_value=("304", '"etag-1"', None, "")):
        st304 = asyncio.run(mgr.check_for_updates(force=False))
    assert st304.update_available is True
    assert st304.latest_version == "2.2.0"

    # Offline error does not erase cached release
    with patch.object(mgr, "_fetch_releases_sync", return_value=("error", '"etag-1"', None, "Offline")):
        st_err = asyncio.run(mgr.check_for_updates(force=True))
    assert st_err.error == "Offline"
    assert st_err.latest_version == "2.2.0"


def test_install_update_success_and_manual_rollback(tmp_path: Path):
    app_dir = tmp_path / "repo"
    _make_fake_app(app_dir, version="2.1.0")
    tar_path = tmp_path / "jacktrace-v2.2.0.tar.gz"
    digest = _build_release_tarball(
        tar_path,
        "jacktrace-v2.2.0",
        {
            "app/__init__.py": "",
            "app/version.py": 'APP_VERSION = "2.2.0"\n',
            "app/main.py": "MARKER = 'v_new'\n",
            "static/index.html": "<html>2.2.0</html>\n",
            "scripts/helper.sh": "#!/bin/sh\necho new\n",
            "requirements.txt": "fastapi>=0.110.0\n",
        },
    )
    restarted = []
    mgr = UpdateManager(
        app_dir=app_dir,
        data_dir=app_dir / "data",
        current_version="2.1.0",
        restart_hook=lambda mode: restarted.append(mode),
        trusted_public_keys=(),
    )
    mgr._cached_release = {
        "tag_name": "v2.2.0",
        "version": "2.2.0",
        "is_prerelease": False,
        "title": "JackTrace v2.2.0",
        "notes": "Release notes",
        "asset_name": "jacktrace-v2.2.0.tar.gz",
        "asset_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz",
        "asset_size_bytes": tar_path.stat().st_size,
        "sha256_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sha256",
    }

    def fake_dl_file(_url, dest, progress_cb=None):
        dest.write_bytes(tar_path.read_bytes())
        if progress_cb:
            progress_cb(45)
        return tar_path.stat().st_size

    with (
        patch("app.updater.detect_install_environment", return_value=("systemd", True, "")),
        patch.object(mgr, "_download_text_sync", return_value=f"{digest}  jacktrace-v2.2.0.tar.gz\n"),
        patch.object(mgr, "_download_file_sync", side_effect=fake_dl_file),
        patch.object(mgr, "_run_smoke_test", return_value=(True, "2.2.0")),
    ):
        ok, msg = asyncio.run(mgr.install_update())

    assert ok is True
    assert "2.2.0" in msg
    assert restarted == ["systemd"]
    assert "v_new" in (app_dir / "app" / "main.py").read_text(encoding="utf-8")
    assert (app_dir / "data" / "audit.db").read_text(encoding="utf-8") == "USER_DATA_KEEP_ME"
    has_rb, rb_ver = mgr._read_rollback_meta()
    assert has_rb is True
    assert rb_ver == "2.1.0"

    # Manual rollback restores old code and keeps data/
    with (
        patch("app.updater.detect_install_environment", return_value=("systemd", True, "")),
        patch.object(mgr, "_run_smoke_test", return_value=(True, "2.1.0")),
    ):
        rb_ok, rb_msg = asyncio.run(mgr.rollback_update())
    assert rb_ok is True
    assert "2.1.0" in rb_msg
    assert "v_old" in (app_dir / "app" / "main.py").read_text(encoding="utf-8")
    assert (app_dir / "data" / "audit.db").read_text(encoding="utf-8") == "USER_DATA_KEEP_ME"
    assert restarted == ["systemd", "systemd"]


def test_install_update_auto_rolls_back_on_smoke_test_failure(tmp_path: Path):
    app_dir = tmp_path / "repo"
    _make_fake_app(app_dir, version="2.1.0")
    tar_path = tmp_path / "jacktrace-v2.2.0.tar.gz"
    digest = _build_release_tarball(
        tar_path,
        "jacktrace-v2.2.0",
        {
            "app/__init__.py": "",
            "app/version.py": 'APP_VERSION = "2.2.0"\n',
            "app/main.py": "MARKER = 'v_broken'\n",
            "static/index.html": "<html>2.2.0</html>\n",
            "requirements.txt": "fastapi>=0.110.0\n",
        },
    )
    restarted = []
    mgr = UpdateManager(
        app_dir=app_dir,
        data_dir=app_dir / "data",
        current_version="2.1.0",
        restart_hook=lambda mode: restarted.append(mode),
        trusted_public_keys=(),
    )
    mgr._cached_release = {
        "tag_name": "v2.2.0",
        "version": "2.2.0",
        "asset_name": "jacktrace-v2.2.0.tar.gz",
        "asset_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz",
        "asset_size_bytes": tar_path.stat().st_size,
        "sha256_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sha256",
    }

    with (
        patch("app.updater.detect_install_environment", return_value=("systemd", True, "")),
        patch.object(mgr, "_download_text_sync", return_value=f"{digest}  jacktrace-v2.2.0.tar.gz\n"),
        patch.object(mgr, "_download_file_sync", side_effect=lambda _u, d, progress_cb=None: d.write_bytes(tar_path.read_bytes())),
        patch.object(mgr, "_run_smoke_test", return_value=(False, "ImportError: bad module")),
    ):
        ok, msg = asyncio.run(mgr.install_update())

    assert ok is False
    assert "Rolled back automatically" in msg
    assert restarted == []
    assert "v_old" in (app_dir / "app" / "main.py").read_text(encoding="utf-8")
    assert (app_dir / "data" / "audit.db").read_text(encoding="utf-8") == "USER_DATA_KEEP_ME"


def test_install_update_rejects_bad_checksum(tmp_path: Path):
    app_dir = tmp_path / "repo"
    _make_fake_app(app_dir, version="2.1.0")
    tar_path = tmp_path / "jacktrace-v2.2.0.tar.gz"
    _build_release_tarball(
        tar_path,
        "jacktrace-v2.2.0",
        {
            "app/version.py": 'APP_VERSION = "2.2.0"\n',
            "app/main.py": "MARKER = 'v_new'\n",
            "static/index.html": "<html>2.2.0</html>\n",
            "requirements.txt": "fastapi>=0.110.0\n",
        },
    )
    mgr = UpdateManager(app_dir=app_dir, data_dir=app_dir / "data", current_version="2.1.0", trusted_public_keys=())
    mgr._cached_release = {
        "tag_name": "v2.2.0",
        "version": "2.2.0",
        "asset_name": "jacktrace-v2.2.0.tar.gz",
        "asset_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz",
        "asset_size_bytes": tar_path.stat().st_size,
        "sha256_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sha256",
    }

    with (
        patch("app.updater.detect_install_environment", return_value=("systemd", True, "")),
        patch.object(mgr, "_download_text_sync", return_value=("f" * 64) + "  jacktrace-v2.2.0.tar.gz\n"),
        patch.object(mgr, "_download_file_sync", side_effect=lambda _u, d, progress_cb=None: d.write_bytes(tar_path.read_bytes())),
    ):
        ok, msg = asyncio.run(mgr.install_update())

    assert ok is False
    assert "checksum mismatch" in msg.lower()
    assert "v_old" in (app_dir / "app" / "main.py").read_text(encoding="utf-8")


# ==================== FASTAPI ROUTES & HEADERS ====================

def test_update_api_endpoints_and_guards(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(app_main.runtime, "update_mgr", UpdateManager(
        app_dir=tmp_path,
        data_dir=tmp_path / "data",
        current_version=APP_VERSION,
    ))
    client = TestClient(app_main.app)

    # Cache-Control header on UI & static assets
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert r_idx.headers.get("cache-control") == "no-cache"
    r_js = client.get("/static/app.js")
    assert r_js.status_code == 200
    assert r_js.headers.get("cache-control") == "no-cache"

    # Status
    r_st = client.get("/api/update/status")
    assert r_st.status_code == 200
    body = r_st.json()
    assert body["current_version"] == APP_VERSION
    assert body["repo"] == "R-j-walker/jacktrace"

    # Config update
    r_cfg = client.post("/api/update/config", json={"auto_check": False, "include_prereleases": True, "check_interval_hours": 12})
    assert r_cfg.status_code == 200
    upd_cfg = r_cfg.json()["update"]
    assert upd_cfg["auto_check"] is False
    assert upd_cfg["include_prereleases"] is True
    assert upd_cfg["check_interval_hours"] == 12

    # Check endpoint (mocked)
    async def _fake_check(force=True):
        return app_main.runtime.update_mgr.snapshot(demo_mode=True)

    with patch.object(app_main.runtime.update_mgr, "check_for_updates", side_effect=_fake_check):
        r_chk = client.post("/api/update/check", json={})
    assert r_chk.status_code == 200

    # Active-test guards (409)
    orig_tap = app_main.runtime.nic_tap.tap.active
    orig_burn = app_main.runtime.burnin.state.running
    try:
        app_main.runtime.nic_tap.tap.active = True
        assert client.post("/api/update/install", json={}).status_code == 409
        app_main.runtime.nic_tap.tap.active = False

        app_main.runtime.burnin.state.running = True
        assert client.post("/api/update/install", json={}).status_code == 409
        app_main.runtime.burnin.state.running = False
    finally:
        app_main.runtime.nic_tap.tap.active = orig_tap
        app_main.runtime.burnin.state.running = orig_burn

    # Demo mode blocks install cleanly with 400
    r_ins = client.post("/api/update/install", json={})
    assert r_ins.status_code == 400
    assert "Demo" in r_ins.json()["detail"]

    # LAN auth check still enforces PIN for remote clients
    r_unauth = client.get("/api/update/status", headers={"X-Forwarded-For": "203.0.113.10"})
    assert r_unauth.status_code == 401


# ==================== OFFLINE ED25519 OTA SIGNATURE VERIFICATION ====================

def test_ed25519_signature_roundtrip_rotation_and_tamper_rejection(tmp_path: Path):
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.updater import parse_ed25519_public_key, verify_release_signature
    from app.version import get_ota_public_keys
    from scripts.sign_release import create_signature_document

    # Embedded production public key(s) in app/version.py must be non-empty and valid Ed25519
    prod_keys = get_ota_public_keys()
    assert len(prod_keys) >= 1
    for pk in prod_keys:
        kid_prod, raw_prod = parse_ed25519_public_key(pk)
        assert len(kid_prod) == 16 and len(raw_prod) == 32

    priv1 = Ed25519PrivateKey.generate()
    priv2 = Ed25519PrivateKey.generate()
    priv_untrusted = Ed25519PrivateKey.generate()

    def _pub_str(p: Ed25519PrivateKey) -> str:
        raw = p.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return "ed25519:" + base64.b64encode(raw).decode("ascii")

    pub1 = _pub_str(priv1)
    pub2 = _pub_str(priv2)
    kid1, _ = parse_ed25519_public_key(pub1)
    kid2, _ = parse_ed25519_public_key(pub2)

    asset_name = "jacktrace-v2.2.0.tar.gz"
    digest = hashlib.sha256(b"release-archive-bytes").hexdigest()

    sig1 = create_signature_document(priv1, asset_name, digest)
    assert verify_release_signature(sig1, asset_name, digest, (pub1,)) == kid1

    # Key rotation: second key verifies when both keys are trusted
    sig2 = create_signature_document(priv2, asset_name, digest)
    assert verify_release_signature(sig2, asset_name, digest, (pub1, pub2)) == kid2

    # Untrusted signer rejected
    sig_bad = create_signature_document(priv_untrusted, asset_name, digest)
    with pytest.raises(ValueError, match="verification failed"):
        verify_release_signature(sig_bad, asset_name, digest, (pub1, pub2))

    # Renamed asset rejected (filename binding)
    with pytest.raises(ValueError, match="asset mismatch"):
        verify_release_signature(sig1, "jacktrace-v2.3.0.tar.gz", digest, (pub1,))

    # Tampered archive digest rejected
    with pytest.raises(ValueError, match="SHA-256"):
        verify_release_signature(sig1, asset_name, "0" * 64, (pub1,))

    # select_best_release skips unsigned releases when require_signature=True
    releases = [
        {
            "tag_name": "v2.3.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {"name": "jacktrace-v2.3.0.tar.gz", "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.3.0/jacktrace-v2.3.0.tar.gz", "size": 100},
                {"name": "jacktrace-v2.3.0.tar.gz.sha256", "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.3.0/jacktrace-v2.3.0.tar.gz.sha256", "size": 64},
            ],
        },
        {
            "tag_name": "v2.2.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {"name": "jacktrace-v2.2.0.tar.gz", "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz", "size": 100},
                {"name": "jacktrace-v2.2.0.tar.gz.sha256", "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sha256", "size": 64},
                {"name": "jacktrace-v2.2.0.tar.gz.sig", "browser_download_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sig", "size": 250},
            ],
        },
    ]
    picked = select_best_release(releases, current_version="2.1.5", require_signature=True)
    assert picked is not None
    assert picked["version"] == "2.2.0"
    assert picked["sig_url"].endswith(".tar.gz.sig")


def test_install_update_enforces_ed25519_signature(tmp_path: Path):
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from scripts.sign_release import create_signature_document

    priv = Ed25519PrivateKey.generate()
    pub_str = "ed25519:" + base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")

    app_dir = tmp_path / "repo"
    _make_fake_app(app_dir, version="2.1.5")
    tar_path = tmp_path / "jacktrace-v2.2.0.tar.gz"
    digest = _build_release_tarball(
        tar_path,
        "jacktrace-v2.2.0",
        {
            "app/__init__.py": "",
            "app/version.py": 'APP_VERSION = "2.2.0"\n',
            "app/main.py": "MARKER = 'v_signed'\n",
            "static/index.html": "<html>2.2.0</html>\n",
            "requirements.txt": "fastapi>=0.110.0\n",
        },
    )
    sig_text = create_signature_document(priv, "jacktrace-v2.2.0.tar.gz", digest)

    mgr = UpdateManager(
        app_dir=app_dir,
        data_dir=app_dir / "data",
        current_version="2.1.5",
        restart_hook=lambda _mode: None,
        trusted_public_keys=(pub_str,),
    )
    base_rel = {
        "tag_name": "v2.2.0",
        "version": "2.2.0",
        "asset_name": "jacktrace-v2.2.0.tar.gz",
        "asset_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz",
        "asset_size_bytes": tar_path.stat().st_size,
        "sha256_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sha256",
        "sig_url": "https://github.com/R-j-walker/jacktrace/releases/download/v2.2.0/jacktrace-v2.2.0.tar.gz.sig",
    }

    # Missing sig_url fails closed
    mgr._cached_release = {**base_rel, "sig_url": ""}
    with (
        patch("app.updater.detect_install_environment", return_value=("systemd", True, "")),
        patch.object(mgr, "_download_text_sync", return_value=f"{digest}  jacktrace-v2.2.0.tar.gz\n"),
        patch.object(mgr, "_download_file_sync", side_effect=lambda _u, d, progress_cb=None: d.write_bytes(tar_path.read_bytes())),
    ):
        ok_missing, msg_missing = asyncio.run(mgr.install_update())
    assert ok_missing is False
    assert "signature" in msg_missing.lower()
    assert "v_old" in (app_dir / "app" / "main.py").read_text(encoding="utf-8")

    # Valid signature succeeds
    mgr._cached_release = dict(base_rel)

    def _dl_text(url: str) -> str:
        if url.endswith(".sig"):
            return sig_text
        return f"{digest}  jacktrace-v2.2.0.tar.gz\n"

    with (
        patch("app.updater.detect_install_environment", return_value=("systemd", True, "")),
        patch.object(mgr, "_download_text_sync", side_effect=_dl_text),
        patch.object(mgr, "_download_file_sync", side_effect=lambda _u, d, progress_cb=None: d.write_bytes(tar_path.read_bytes())),
        patch.object(mgr, "_run_smoke_test", return_value=(True, "2.2.0")),
    ):
        ok_valid, msg_valid = asyncio.run(mgr.install_update())
    assert ok_valid is True
    assert "2.2.0" in msg_valid
    assert "v_signed" in (app_dir / "app" / "main.py").read_text(encoding="utf-8")
