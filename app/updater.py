import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import platform
import py_compile
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .models import UpdateState
from .version import (
    APP_VERSION,
    get_github_repo,
    get_ota_public_keys,
    is_newer_version,
    is_prerelease_version,
    normalize_version,
    parse_semver,
)

logger = logging.getLogger("jacktrace.updater")

ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "codeload.github.com",
    }
)
MANAGED_DIRS = ("app", "static", "branding", "scripts", "systemd")
MANAGED_FILES = ("requirements.txt", "LICENSE", "pyproject.toml")
REQUIRED_STAGED_FILES = ("app/main.py", "app/version.py", "static/index.html", "requirements.txt")
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_EXTRACT_FILES = 5000
MAX_EXTRACT_BYTES = 250 * 1024 * 1024
MAX_NOTES_CHARS = 16000
OTA_SIG_FORMAT = "jacktrace-ota-v1"
MAX_SIG_BYTES = 4096
SERVICE_NAME = "pi-nettester.service"
_ENV_CACHE_TTL_SEC = 60.0
_SHA256_HEX_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.tar\.gz$")

_ENV_CACHE: Dict[Tuple[str, bool, bool], Tuple[float, Tuple[str, bool, str]]] = {}


def invalidate_env_cache() -> None:
    _ENV_CACHE.clear()


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_utc_display() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _parse_iso_ts(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        clean = ts.strip()
        if clean.endswith("Z"):
            clean = clean[:-1] + "+00:00"
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (TypeError, ValueError):
        return None


def validate_asset_name(name: str) -> str:
    """Validate release archive filename against traversal and unexpected extensions."""
    clean = (name or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean or not _ASSET_NAME_RE.fullmatch(clean):
        raise ValueError(f"Unsafe release asset name rejected: {name!r}")
    return clean


_PEP508_REQ_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*"
    r"(?:\[[A-Za-z0-9,._\s-]+\])?"
    r"(?:\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+_!-]+"
    r"(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+_!-]+)*)?"
    r"(?:\s*;[A-Za-z0-9._\s\"'=<>!()andor-]+)?$"
)


def validate_requirements_file(req_path: Path) -> None:
    """Enforce a strict PEP 508 allowlist in staged requirements.txt (no flags, URLs, or paths)."""
    text = req_path.read_text(encoding="utf-8")
    for raw_line in text.splitlines():
        if raw_line.rstrip().endswith("\\"):
            raise ValueError(f"Line continuation in requirements.txt rejected: {raw_line.strip()[:80]}")
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            raise ValueError(f"Unsafe pip flag in requirements.txt rejected: {line[:80]}")
        low = line.lower()
        if "://" in low or " @ " in line or low.startswith(("git+", "hg+", "svn+", "bzr+", "file:", "/", "./", "../")):
            raise ValueError(f"Unsafe URL/path dependency in requirements.txt rejected: {line[:80]}")
        if not _PEP508_REQ_RE.fullmatch(line):
            raise ValueError(f"Disallowed requirement entry in requirements.txt rejected: {line[:80]}")


def validate_download_url(url: str, expected_repo: Optional[str] = None) -> str:
    """Enforce HTTPS and strict GitHub host (and optional repository path) allowlist."""
    clean = (url or "").strip()
    if not clean:
        raise ValueError("Download URL is empty")
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Download URL must use https:// (got '{parsed.scheme}')")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_DOWNLOAD_HOSTS:
        raise ValueError(f"Download host '{host}' is not in the GitHub allowlist")
    if expected_repo:
        repo_norm = expected_repo.strip("/").lower()
        path_low = (parsed.path or "").lower()
        if host == "github.com" and not path_low.startswith(f"/{repo_norm}/"):
            raise ValueError(f"Download URL path does not match configured repository '{expected_repo}'")
        if host == "api.github.com" and not path_low.startswith(f"/repos/{repo_norm}/"):
            raise ValueError(f"API URL path does not match configured repository '{expected_repo}'")
    return clean


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        validate_download_url(abs_url)
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _build_safe_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_AllowlistedRedirectHandler())


def _is_live_usb_root() -> bool:
    return Path("/run/live/medium").exists() or Path("/lib/live/mount/medium").exists()


def _is_systemd_service_active() -> bool:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False
    try:
        proc = subprocess.run(
            [systemctl, "is-active", "--quiet", SERVICE_NAME],
            capture_output=True,
            timeout=2.0,
            check=False,
        )
        return proc.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def detect_install_environment(
    app_dir: Path,
    demo_mode: bool = False,
    overlayfs_active: bool = False,
    use_cache: bool = True,
) -> Tuple[str, bool, str]:
    """Return (install_mode, can_install, block_or_warning_reason)."""
    if demo_mode or os.name == "nt" or platform.system() != "Linux":
        return (
            "demo",
            False,
            "In-app install is disabled in Demo / non-Linux mode (use git pull locally)",
        )
    if overlayfs_active:
        return (
            "overlayfs_ro",
            False,
            "Read-Only Root (OverlayFS) is active — disable RO Root in System tab and reboot before updating",
        )

    cache_key = (str(app_dir), bool(demo_mode), bool(overlayfs_active))
    now_m = time.monotonic()
    if use_cache:
        cached = _ENV_CACHE.get(cache_key)
        if cached and (now_m - cached[0]) < _ENV_CACHE_TTL_SEC:
            return cached[1]

    if _is_live_usb_root():
        result = (
            "live_usb",
            True,
            "Live USB (RAM-only): update applies for this session only until reboot — flash the latest ISO for permanent updates",
        )
    elif _is_systemd_service_active():
        if os.access(app_dir, os.W_OK):
            result = ("systemd", True, "")
        else:
            result = ("systemd", False, f"Install directory {app_dir} is not writable")
    else:
        if os.access(app_dir, os.W_OK):
            result = (
                "local_dev",
                True,
                "Running outside pi-nettester.service — restart JackTrace manually after install",
            )
        else:
            result = ("local_dev", False, f"Install directory {app_dir} is not writable")

    _ENV_CACHE[cache_key] = (now_m, result)
    return result


def select_best_release(
    releases: List[Dict[str, Any]],
    current_version: str,
    include_prereleases: bool = False,
    require_signature: Optional[bool] = None,
) -> Optional[Dict[str, Any]]:
    """Select the highest SemVer GitHub release containing .tar.gz, .sha256 (and .sig when required)."""
    if require_signature is None:
        require_signature = bool(get_ota_public_keys())

    best_tuple = None
    best_info: Optional[Dict[str, Any]] = None

    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        parsed = parse_semver(tag)
        if parsed is None:
            continue

        is_pre = bool(rel.get("prerelease")) or is_prerelease_version(tag)
        if is_pre and not include_prereleases:
            continue

        assets = rel.get("assets") or []
        if not isinstance(assets, list):
            continue

        tar_candidates = []
        sha_map: Dict[str, Dict[str, Any]] = {}
        sig_map: Dict[str, Dict[str, Any]] = {}
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "").strip()
            dl_url = str(asset.get("browser_download_url") or "").strip()
            if not name or not dl_url:
                continue
            lower = name.lower()
            if lower.endswith(".tar.gz.sha256"):
                sha_map[lower[: -len(".sha256")]] = asset
            elif lower.endswith(".tar.gz.sig"):
                sig_map[lower[: -len(".sig")]] = asset
            elif lower.endswith(".tar.gz"):
                tar_candidates.append(asset)

        expected_tar_names = {
            f"jacktrace-{tag}.tar.gz".lower(),
            f"jacktrace-v{normalize_version(tag)}.tar.gz".lower(),
        }
        chosen_tar = None
        chosen_sha = None
        chosen_sig = None
        for tar_asset in tar_candidates:
            tname = str(tar_asset.get("name") or "").lower()
            if tname not in expected_tar_names:
                continue
            if tname in sha_map:
                if require_signature and tname not in sig_map:
                    continue
                chosen_tar = tar_asset
                chosen_sha = sha_map[tname]
                chosen_sig = sig_map.get(tname)
                break

        if chosen_tar is None or chosen_sha is None:
            continue

        if best_tuple is None or parsed > best_tuple:
            best_tuple = parsed
            notes = str(rel.get("body") or "")
            if len(notes) > MAX_NOTES_CHARS:
                notes = notes[:MAX_NOTES_CHARS].rstrip() + "\n\n...(truncated)"
            best_info = {
                "tag_name": tag,
                "version": normalize_version(tag),
                "is_prerelease": is_pre,
                "title": str(rel.get("name") or f"JackTrace {tag}").strip(),
                "notes": notes,
                "published_at": rel.get("published_at") or None,
                "html_url": str(rel.get("html_url") or "").strip(),
                "asset_name": str(chosen_tar.get("name") or "").strip(),
                "asset_url": str(chosen_tar.get("browser_download_url") or "").strip(),
                "asset_size_bytes": int(chosen_tar.get("size") or 0),
                "sha256_url": str(chosen_sha.get("browser_download_url") or "").strip(),
                "sig_url": str(chosen_sig.get("browser_download_url") or "").strip() if chosen_sig else "",
            }

    return best_info


def parse_sha256_text(text: str, expected_filename: str = "") -> str:
    """Extract a 64-hex SHA-256 digest from sha256sum output."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if expected_filename:
        target_name = os.path.basename(expected_filename).lower()
        saw_named_entry = False
        for ln in lines:
            parts = ln.split()
            if len(parts) >= 2:
                saw_named_entry = True
                fname = os.path.basename(parts[-1].lstrip("*")).lower()
                if fname == target_name:
                    m = _SHA256_HEX_RE.search(parts[0])
                    if m:
                        return m.group(1).lower()
        if saw_named_entry:
            raise ValueError(f"Checksum for {expected_filename!r} not found in .sha256 asset")
        if len(lines) == 1 and len(lines[0].split()) == 1:
            m = _SHA256_HEX_RE.fullmatch(lines[0])
            if m:
                return m.group(1).lower()
        raise ValueError(f"Checksum for {expected_filename!r} not found in .sha256 asset")
    for ln in lines:
        m = _SHA256_HEX_RE.search(ln)
        if m:
            return m.group(1).lower()
    raise ValueError("Could not parse a valid SHA-256 checksum from release .sha256 asset")


def compute_file_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def verify_file_sha256(file_path: Path, expected_hex: str) -> bool:
    clean_exp = (expected_hex or "").strip().lower()
    if len(clean_exp) != 64:
        return False
    actual = compute_file_sha256(file_path)
    return hmac.compare_digest(actual, clean_exp)


def build_ota_sign_payload(asset_name: str, file_sha256: str) -> bytes:
    """Build the domain-separated message signed by the offline Ed25519 release key."""
    return f"{OTA_SIG_FORMAT}\n{asset_name.strip()}\n{file_sha256.strip().lower()}\n".encode("utf-8")


def parse_ed25519_public_key(key_str: str) -> Tuple[str, bytes]:
    """Parse 'ed25519:<base64>' into (key_id_16hex, raw_32_byte_public_key)."""
    clean = (key_str or "").strip()
    if not clean.startswith("ed25519:"):
        raise ValueError(f"Unsupported OTA public key format: {clean[:24]!r}")
    b64_part = clean[len("ed25519:") :].strip()
    try:
        raw = base64.b64decode(b64_part, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 in OTA public key") from exc
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes (got {len(raw)})")
    key_id = hashlib.sha256(raw).hexdigest()[:16]
    return key_id, raw


def verify_release_signature(
    sig_text: str,
    asset_name: str,
    file_sha256: str,
    trusted_public_keys: Tuple[str, ...],
) -> str:
    """Verify a detached .sig JSON document against trusted Ed25519 public keys.

    Returns the verified key_id on success; raises ValueError on any mismatch or failure.
    """
    if not trusted_public_keys:
        raise ValueError("No trusted OTA public keys configured")
    if not sig_text or len(sig_text.encode("utf-8", errors="replace")) > MAX_SIG_BYTES:
        raise ValueError("Release signature file is empty or exceeds size limit")

    try:
        doc = json.loads(sig_text)
    except ValueError as exc:
        raise ValueError("Release signature file is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError("Release signature document must be a JSON object")

    if doc.get("format") != OTA_SIG_FORMAT:
        raise ValueError(f"Unsupported release signature format: {doc.get('format')!r}")
    if doc.get("alg") != "ed25519":
        raise ValueError(f"Unsupported release signature algorithm: {doc.get('alg')!r}")

    sig_asset = str(doc.get("asset") or "").strip()
    if sig_asset != asset_name.strip():
        raise ValueError(f"Signature asset mismatch (signed {sig_asset!r}, expected {asset_name!r})")

    sig_sha = str(doc.get("sha256") or "").strip().lower()
    actual_sha = (file_sha256 or "").strip().lower()
    if len(sig_sha) != 64 or not hmac.compare_digest(sig_sha, actual_sha):
        raise ValueError("Signature SHA-256 does not match downloaded archive")

    sig_b64 = str(doc.get("signature") or "").strip()
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 in release signature") from exc
    if len(sig_bytes) != 64:
        raise ValueError(f"Ed25519 signature must be 64 bytes (got {len(sig_bytes)})")

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ValueError("cryptography package is required for OTA signature verification") from exc

    payload = build_ota_sign_payload(sig_asset, actual_sha)
    declared_key_id = str(doc.get("key_id") or "").strip().lower()

    parsed_keys: List[Tuple[str, bytes]] = [parse_ed25519_public_key(k) for k in trusted_public_keys]
    # Try matching key_id first, then any remaining trusted key
    ordered = [kp for kp in parsed_keys if declared_key_id and kp[0] == declared_key_id] + [
        kp for kp in parsed_keys if not declared_key_id or kp[0] != declared_key_id
    ]
    for kid, raw_pub in ordered:
        try:
            pub = Ed25519PublicKey.from_public_bytes(raw_pub)
            pub.verify(sig_bytes, payload)
            return kid
        except InvalidSignature:
            continue

    raise ValueError("Release signature verification failed — untrusted or tampered archive")


def safe_extract_tarball(archive_path: Path, dest_dir: Path) -> Path:
    """Safely extract a .tar.gz archive blocking symlinks, devices, path traversal, and bombs."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()

    with tarfile.open(archive_path, mode="r:gz") as tf:
        members = tf.getmembers()
        if len(members) > MAX_EXTRACT_FILES:
            raise ValueError(f"Archive contains too many entries ({len(members)} > {MAX_EXTRACT_FILES})")
        declared_total = 0
        for member in members:
            if member.issym() or member.islnk() or member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"Unsafe archive entry type rejected: {member.name}")
            name = member.name.replace("\\", "/")
            if not name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
                raise ValueError(f"Unsafe absolute path in archive: {member.name}")
            parts = name.split("/")
            if ".." in parts:
                raise ValueError(f"Path traversal in archive rejected: {member.name}")
            target = (dest_root / name).resolve()
            if target != dest_root and not str(target).startswith(str(dest_root) + os.sep):
                raise ValueError(f"Archive entry escapes staging directory: {member.name}")
            if member.isfile():
                declared_total += max(0, int(member.size))
                if declared_total > MAX_EXTRACT_BYTES:
                    raise ValueError("Archive exceeds maximum uncompressed size limit")

        extracted_total = 0
        for member in members:
            name = member.name.replace("\\", "/")
            while name.startswith("./"):
                name = name.removeprefix("./")
            if not name or name == ".":
                continue
            target = dest_root / name
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open(target, "wb") as out:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        extracted_total += len(chunk)
                        if extracted_total > MAX_EXTRACT_BYTES:
                            raise ValueError("Archive exceeds maximum uncompressed size limit")
                        out.write(chunk)
                # Preserve safe executable bit only (strip setuid/setgid/sticky)
                mode = member.mode & 0o755
                if mode:
                    try:
                        os.chmod(target, mode)
                    except OSError:
                        pass

    if (dest_root / "app" / "main.py").is_file():
        return dest_root

    subdirs = [p for p in dest_root.iterdir() if p.is_dir()]
    if len(subdirs) == 1 and (subdirs[0] / "app" / "main.py").is_file():
        return subdirs[0]

    raise ValueError("Extracted release archive does not contain app/main.py")


def _atomic_write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".upd_tmp_", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _copy_managed_tree(src_root: Path, dst_root: Path) -> None:
    staged_swaps: List[Tuple[Path, Path, Path]] = []
    try:
        for dname in MANAGED_DIRS:
            src_d = src_root / dname
            dst_d = dst_root / dname
            if not src_d.is_dir():
                continue
            tmp_new = dst_root / f".jt_new_{dname}"
            tmp_old = dst_root / f".jt_old_{dname}"
            for p in (tmp_new, tmp_old):
                if p.exists():
                    shutil.rmtree(p)
            shutil.copytree(
                src_d,
                tmp_new,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )
            if dname == "scripts":
                for sh_file in tmp_new.glob("*.sh"):
                    try:
                        os.chmod(sh_file, 0o755)
                    except OSError:
                        pass
            staged_swaps.append((tmp_new, dst_d, tmp_old))

        for tmp_new, dst_d, tmp_old in staged_swaps:
            if dst_d.exists():
                os.replace(dst_d, tmp_old)
            os.replace(tmp_new, dst_d)
            if tmp_old.exists():
                shutil.rmtree(tmp_old, ignore_errors=True)
    except Exception:
        for tmp_new, dst_d, tmp_old in staged_swaps:
            if tmp_old.exists() and not dst_d.exists():
                with_err = False
                try:
                    os.replace(tmp_old, dst_d)
                except OSError:
                    with_err = True
                if not with_err:
                    pass
            if tmp_new.exists():
                shutil.rmtree(tmp_new, ignore_errors=True)
        raise

    for fname in MANAGED_FILES:
        src_f = src_root / fname
        dst_f = dst_root / fname
        if src_f.is_file():
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            tmp_f = dst_f.parent / f".jt_new_{dst_f.name}"
            shutil.copy2(src_f, tmp_f)
            os.replace(tmp_f, dst_f)


def _files_sha256_equal(a: Path, b: Path) -> bool:
    if not a.is_file() or not b.is_file():
        return False
    return hmac.compare_digest(compute_file_sha256(a), compute_file_sha256(b))


class UpdateManager:
    """Checks GitHub Releases for JackTrace updates and performs safe staged installs with rollback."""

    def __init__(
        self,
        app_dir: Path,
        data_dir: Path,
        on_change: Optional[Callable[[], None]] = None,
        current_version: str = APP_VERSION,
        repo: Optional[str] = None,
        restart_hook: Optional[Callable[[str], None]] = None,
        trusted_public_keys: Optional[Tuple[str, ...]] = None,
    ) -> None:
        self.app_dir = Path(app_dir)
        self.data_dir = Path(data_dir)
        self.settings_path = self.data_dir / "update_settings.json"
        self.staging_dir = self.data_dir / ".update_staging"
        self.backup_dir = self.data_dir / ".rollback_backup"
        self._on_change = on_change
        self.current_version = normalize_version(current_version)
        self.repo = repo or get_github_repo()
        self._restart_hook = restart_hook
        self._trusted_public_keys_override = trusted_public_keys
        self._op_lock = asyncio.Lock()

        self.auto_check: bool = True
        self.include_prereleases: bool = False
        self.check_interval_hours: int = 6
        self._etag: str = ""
        self._last_checked_iso: Optional[str] = None
        self._cached_release: Optional[Dict[str, Any]] = None

        self.stage: str = "idle"
        self.busy: bool = False
        self.progress_pct: int = 0
        self.status_detail: str = "Ready"
        self.error: str = ""

        self._load_settings()
        if self._cached_release:
            if is_newer_version(str(self._cached_release.get("version") or ""), self.current_version):
                self.status_detail = f"Update v{self._cached_release['version']} available"
            else:
                self.status_detail = f"Up to date (v{self.current_version})"

    def _get_trusted_public_keys(self) -> Tuple[str, ...]:
        if self._trusted_public_keys_override is not None:
            return self._trusted_public_keys_override
        return get_ota_public_keys()

    @property
    def is_busy(self) -> bool:
        return self.busy or self._op_lock.locked()

    def _notify(self) -> None:
        if self._on_change is not None:
            try:
                self._on_change()
            except Exception:
                pass

    def _set_progress(self, stage: str, pct: int, detail: str, error: str = "") -> None:
        self.stage = stage
        self.progress_pct = max(0, min(100, int(pct)))
        self.status_detail = detail
        self.error = error
        self._notify()

    def _load_settings(self) -> None:
        if not self.settings_path.is_file():
            return
        try:
            raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            self.auto_check = bool(raw.get("auto_check", True))
            self.include_prereleases = bool(raw.get("include_prereleases", False))
            self.check_interval_hours = max(1, min(168, int(raw.get("check_interval_hours", 6))))
            self._etag = str(raw.get("etag") or "").strip()
            self._last_checked_iso = raw.get("last_checked_at") or None
            cached = raw.get("cached_release")
            if isinstance(cached, dict):
                try:
                    validate_asset_name(str(cached.get("asset_name") or ""))
                    validate_download_url(str(cached.get("asset_url") or ""), expected_repo=self.repo)
                    validate_download_url(str(cached.get("sha256_url") or ""), expected_repo=self.repo)
                    if cached.get("sig_url"):
                        validate_download_url(str(cached.get("sig_url") or ""), expected_repo=self.repo)
                    self._cached_release = cached
                except ValueError:
                    logger.warning("Ignoring tampered or invalid cached_release in update_settings.json")
                    self._cached_release = None
            else:
                self._cached_release = None
        except (OSError, ValueError, TypeError):
            logger.debug("Could not load update_settings.json; using defaults")

    def _save_settings(self) -> None:
        try:
            _atomic_write_json(
                self.settings_path,
                {
                    "auto_check": self.auto_check,
                    "include_prereleases": self.include_prereleases,
                    "check_interval_hours": self.check_interval_hours,
                    "etag": self._etag,
                    "last_checked_at": self._last_checked_iso,
                    "cached_release": self._cached_release,
                },
            )
        except OSError as exc:
            logger.warning("Failed to persist update settings: %s", exc)

    def _read_rollback_meta(self) -> Tuple[bool, str]:
        meta_path = self.backup_dir / "meta.json"
        if not meta_path.is_file():
            return False, ""
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if (self.backup_dir / "app" / "main.py").is_file():
                return True, str(meta.get("version") or "previous")
        except (OSError, ValueError):
            pass
        return False, ""

    def should_auto_check(self) -> bool:
        if not self.auto_check or self.is_busy:
            return False
        if not self._last_checked_iso:
            return True
        last_ts = _parse_iso_ts(self._last_checked_iso)
        if last_ts is None:
            return True
        return (time.time() - last_ts) >= (self.check_interval_hours * 3600)

    async def run_auto_check_loop(
        self,
        stop_flag: asyncio.Event,
        initial_delay_sec: float = 60.0,
        poll_interval_sec: float = 1800.0,
    ) -> None:
        try:
            await asyncio.sleep(initial_delay_sec)
        except asyncio.CancelledError:
            return
        while not stop_flag.is_set():
            try:
                if self.should_auto_check():
                    await self.check_for_updates(force=False)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("update auto-check loop iteration failed")
            try:
                await asyncio.sleep(poll_interval_sec)
            except asyncio.CancelledError:
                break

    def update_config(
        self,
        auto_check: Optional[bool] = None,
        include_prereleases: Optional[bool] = None,
        check_interval_hours: Optional[int] = None,
    ) -> None:
        if auto_check is not None:
            self.auto_check = bool(auto_check)
        if include_prereleases is not None:
            new_pre = bool(include_prereleases)
            if new_pre != self.include_prereleases:
                self.include_prereleases = new_pre
                self._etag = ""
                if not new_pre and self._cached_release and self._cached_release.get("is_prerelease"):
                    self._cached_release = None
        if check_interval_hours is not None:
            self.check_interval_hours = max(1, min(168, int(check_interval_hours)))
        self._save_settings()
        self._notify()

    def _fetch_releases_sync(self, force: bool = False) -> Tuple[str, str, Optional[List[Dict[str, Any]]], str]:
        """Return (status, new_etag, releases_list_or_none, error_msg) where status in {'200','304','error'}."""
        url = f"https://api.github.com/repos/{self.repo}/releases?per_page=20"
        validate_download_url(url, expected_repo=self.repo)
        headers = {
            "User-Agent": f"JackTrace-Updater/{self.current_version}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if not force and self._etag:
            headers["If-None-Match"] = self._etag

        req = urllib.request.Request(url, headers=headers, method="GET")
        opener = _build_safe_opener()
        try:
            with opener.open(req, timeout=12.0) as resp:
                code = int(getattr(resp, "status", 200))
                new_etag = str(resp.headers.get("ETag") or "").strip()
                raw = resp.read().decode("utf-8", errors="replace")
                if code == 304:
                    return "304", (new_etag or self._etag), None, ""
                data = json.loads(raw)
                if not isinstance(data, list):
                    return "error", self._etag, None, "Unexpected GitHub API response format"
                return "200", new_etag, data, ""
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return "304", self._etag, None, ""
            if exc.code == 404:
                return "error", self._etag, None, f"Repository {self.repo} not found or private"
            if exc.code == 403:
                return "error", self._etag, None, "GitHub API rate limit reached — retry later"
            return "error", self._etag, None, f"GitHub HTTP {exc.code}: {exc.reason}"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return "error", self._etag, None, f"Offline or GitHub unreachable ({exc})"
        except ValueError as exc:
            return "error", self._etag, None, f"Invalid GitHub response: {exc}"

    async def check_for_updates(self, force: bool = False) -> UpdateState:
        if self._op_lock.locked():
            return self.snapshot()
        async with self._op_lock:
            self.busy = True
            self._set_progress("checking", 20, "Checking GitHub Releases...")
            try:
                status, new_etag, releases, err = await asyncio.to_thread(self._fetch_releases_sync, force)
                if status == "304":
                    self._last_checked_iso = _now_utc_iso()
                    self._etag = new_etag or self._etag
                    self._save_settings()
                    cached_ver = str((self._cached_release or {}).get("version") or "")
                    if cached_ver and is_newer_version(cached_ver, self.current_version):
                        self._set_progress("idle", 0, f"Update v{cached_ver} available")
                    else:
                        self._set_progress("idle", 0, f"Up to date (v{self.current_version})")
                elif status == "200" and releases is not None:
                    self._last_checked_iso = _now_utc_iso()
                    self._etag = new_etag
                    best = select_best_release(
                        releases,
                        current_version=self.current_version,
                        include_prereleases=self.include_prereleases,
                        require_signature=bool(self._get_trusted_public_keys()),
                    )
                    self._cached_release = best
                    self._save_settings()
                    if best and is_newer_version(str(best["version"]), self.current_version):
                        self._set_progress("idle", 0, f"Update v{best['version']} available")
                    elif best:
                        self._set_progress("idle", 0, f"Up to date (v{self.current_version})")
                    else:
                        self._set_progress("idle", 0, f"No matching app release found (running v{self.current_version})")
                else:
                    self._set_progress("error", 0, "Update check failed", error=err or "GitHub unreachable")
            finally:
                self.busy = False
                self._notify()
        return self.snapshot()

    def _download_text_sync(self, url: str) -> str:
        safe_url = validate_download_url(url, expected_repo=self.repo)
        req = urllib.request.Request(
            safe_url,
            headers={"User-Agent": f"JackTrace-Updater/{self.current_version}"},
            method="GET",
        )
        opener = _build_safe_opener()
        with opener.open(req, timeout=20.0) as resp:
            data = resp.read(65536)
            return data.decode("utf-8", errors="replace")

    def _download_file_sync(
        self,
        url: str,
        dest_path: Path,
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> int:
        safe_url = validate_download_url(url, expected_repo=self.repo)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(
            safe_url,
            headers={"User-Agent": f"JackTrace-Updater/{self.current_version}"},
            method="GET",
        )
        opener = _build_safe_opener()
        total = 0
        with opener.open(req, timeout=60.0) as resp, open(dest_path, "wb") as out:
            content_len = int(resp.headers.get("Content-Length") or 0)
            if content_len > MAX_ARCHIVE_BYTES:
                raise ValueError(f"Release archive exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB safety limit")
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    raise ValueError(f"Release archive exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB safety limit")
                out.write(chunk)
                if progress_cb and content_len > 0:
                    pct = 15 + int(round((total / content_len) * 30))
                    progress_cb(min(45, pct))
        return total

    def _find_python_and_pip(self) -> Tuple[str, Optional[str]]:
        if os.name == "nt":
            venv_py = self.app_dir / ".venv" / "Scripts" / "python.exe"
            venv_pip = self.app_dir / ".venv" / "Scripts" / "pip.exe"
        else:
            venv_py = self.app_dir / ".venv" / "bin" / "python"
            venv_pip = self.app_dir / ".venv" / "bin" / "pip"
        py_bin = str(venv_py) if venv_py.is_file() else shutil.which("python3") or shutil.which("python") or "python3"
        pip_bin = str(venv_pip) if venv_pip.is_file() else None
        return py_bin, pip_bin

    def _run_smoke_test(self) -> Tuple[bool, str]:
        py_bin, _ = self._find_python_and_pip()
        env = os.environ.copy()
        env["NETTESTER_DEMO"] = "1"
        try:
            proc = subprocess.run(
                [py_bin, "-c", "import app.main, app.version; print(app.version.APP_VERSION)"],
                cwd=str(self.app_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=20.0,
                check=False,
            )
            if proc.returncode == 0:
                return True, (proc.stdout or "").strip()
            detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            return False, detail[-280:]
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return False, str(exc)[:200]

    def _create_backup(self) -> None:
        tmp_backup = self.data_dir / ".rollback_backup_tmp"
        if tmp_backup.exists():
            shutil.rmtree(tmp_backup)
        tmp_backup.mkdir(parents=True, exist_ok=True)
        _copy_managed_tree(self.app_dir, tmp_backup)
        _atomic_write_json(
            tmp_backup / "meta.json",
            {"version": self.current_version, "backed_up_at": _now_utc_iso()},
        )
        if self.backup_dir.exists():
            shutil.rmtree(self.backup_dir)
        os.replace(tmp_backup, self.backup_dir)

    def _restore_from_backup(self) -> None:
        if not self.backup_dir.is_dir():
            raise RuntimeError("No rollback backup directory found")
        _copy_managed_tree(self.backup_dir, self.app_dir)

    def _schedule_restart(self, install_mode: str) -> None:
        if self._restart_hook is not None:
            self._restart_hook(install_mode)
            return
        if install_mode == "systemd" and os.name != "nt":
            subprocess.Popen(
                ["bash", "-c", f"sleep 1.5 && systemctl restart --no-block {SERVICE_NAME}"],
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def _install_sync(
        self,
        release_info: Dict[str, Any],
        install_mode: str,
    ) -> Tuple[bool, str]:
        try:
            target_ver = normalize_version(str(release_info["version"]))
            tag_name = str(release_info.get("tag_name") or "").strip()
            asset_name = validate_asset_name(str(release_info["asset_name"]))
            expected_asset = f"jacktrace-{tag_name}.tar.gz" if tag_name else f"jacktrace-v{target_ver}.tar.gz"
            expected_alts = {expected_asset.lower(), f"jacktrace-v{target_ver}.tar.gz".lower()}
            if asset_name.lower() not in expected_alts:
                raise ValueError("Release archive filename does not match target version tag")
            if not is_newer_version(target_ver, self.current_version):
                raise ValueError(f"Release version {target_ver} is not newer than installed {self.current_version}")
            asset_url = validate_download_url(str(release_info["asset_url"]), expected_repo=self.repo)
            sha256_url = validate_download_url(str(release_info["sha256_url"]), expected_repo=self.repo)

            if self.staging_dir.exists():
                shutil.rmtree(self.staging_dir)
            self.staging_dir.mkdir(parents=True, exist_ok=True)
            archive_path = (self.staging_dir / asset_name).resolve()
            if archive_path.parent != self.staging_dir.resolve():
                raise ValueError("Resolved release archive path escapes staging directory")
            extract_dir = self.staging_dir / "extracted"

            self._set_progress("downloading", 10, f"Downloading checksum for v{target_ver}...")
            sha_text = self._download_text_sync(sha256_url)
            expected_hex = parse_sha256_text(sha_text, expected_filename=asset_name)

            self._set_progress("downloading", 15, f"Downloading {asset_name}...")
            last_pct = [15]

            def _on_pct(p: int) -> None:
                if p >= last_pct[0] + 5 or p >= 45:
                    last_pct[0] = p
                    self._set_progress("downloading", p, f"Downloading {asset_name} ({p}%)...")

            self._download_file_sync(asset_url, archive_path, progress_cb=_on_pct)

            self._set_progress("verifying", 50, "Verifying SHA-256 checksum...")
            actual_hex = compute_file_sha256(archive_path)
            if len(expected_hex) != 64 or not hmac.compare_digest(actual_hex, expected_hex.lower()):
                raise ValueError("SHA-256 checksum mismatch — download may be corrupted or tampered")

            trusted_keys = self._get_trusted_public_keys()
            if trusted_keys:
                sig_url = str(release_info.get("sig_url") or "").strip()
                if not sig_url:
                    raise ValueError("Release is missing required cryptographic signature (.sig) asset")
                validate_download_url(sig_url, expected_repo=self.repo)
                self._set_progress("verifying", 55, "Verifying cryptographic release signature...")
                sig_text = self._download_text_sync(sig_url)
                verified_kid = verify_release_signature(
                    sig_text,
                    asset_name=asset_name,
                    file_sha256=actual_hex,
                    trusted_public_keys=trusted_keys,
                )
                logger.info("Verified OTA Ed25519 signature for %s (key_id=%s)", asset_name, verified_kid)

            self._set_progress("extracting", 60, "Extracting and validating release files...")
            staged_root = safe_extract_tarball(archive_path, extract_dir)
            for rel_req in REQUIRED_STAGED_FILES:
                if not (staged_root / rel_req).is_file():
                    raise ValueError(f"Release archive missing required file: {rel_req}")

            for py_file in (staged_root / "app").rglob("*.py"):
                py_compile.compile(str(py_file), doraise=True)

            staged_req = staged_root / "requirements.txt"
            live_req = self.app_dir / "requirements.txt"
            validate_requirements_file(staged_req)
            if not _files_sha256_equal(staged_req, live_req):
                _, pip_bin = self._find_python_and_pip()
                if pip_bin:
                    self._set_progress("dependencies", 70, "Installing updated Python dependencies...")
                    proc = subprocess.run(
                        [pip_bin, "install", "--no-cache-dir", "-r", str(staged_req)],
                        capture_output=True,
                        text=True,
                        timeout=180.0,
                        check=False,
                    )
                    if proc.returncode != 0:
                        err_tail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[-220:]
                        raise RuntimeError(f"Dependency install failed (live app untouched): {err_tail}")

            self._set_progress("installing", 82, f"Backing up v{self.current_version} and installing v{target_ver}...")
            self._create_backup()
            try:
                _copy_managed_tree(staged_root, self.app_dir)
                ok_smoke, smoke_out = self._run_smoke_test()
                if not ok_smoke:
                    raise RuntimeError(f"Smoke test failed: {smoke_out}")
                installed_ver = normalize_version(smoke_out)
                if installed_ver != target_ver or not is_newer_version(installed_ver, self.current_version):
                    raise RuntimeError(
                        f"Installed version mismatch/downgrade rejected (got {installed_ver!r}, expected {target_ver!r})"
                    )
            except Exception as swap_exc:
                logger.error("Update install failed after swap; rolling back automatically: %s", swap_exc)
                try:
                    self._restore_from_backup()
                except Exception as rb_exc:
                    raise RuntimeError(f"Install failed ({swap_exc}) AND rollback error: {rb_exc}") from rb_exc
                raise RuntimeError(f"Rolled back automatically — {swap_exc}") from swap_exc

            shutil.rmtree(self.staging_dir, ignore_errors=True)
            if install_mode == "systemd":
                self._set_progress("restarting", 100, f"Installed v{target_ver} — restarting JackTrace...")
                self._schedule_restart(install_mode)
            else:
                self._set_progress(
                    "idle",
                    100,
                    f"Installed v{target_ver} — restart JackTrace to activate",
                )
            return True, f"Installed v{target_ver}"
        except Exception as exc:
            shutil.rmtree(self.staging_dir, ignore_errors=True)
            msg = str(exc)[:280]
            self._set_progress("error", 0, "Update install failed", error=msg)
            return False, msg

    async def install_update(
        self,
        demo_mode: bool = False,
        overlayfs_active: bool = False,
        allow_ephemeral_live: bool = False,
    ) -> Tuple[bool, str]:
        if self._op_lock.locked():
            return False, "An update operation is already in progress"

        install_mode, can_install, block_reason = detect_install_environment(
            self.app_dir, demo_mode=demo_mode, overlayfs_active=overlayfs_active
        )
        if not can_install:
            return False, block_reason or "In-app install is not available in this environment"
        if install_mode == "live_usb" and not allow_ephemeral_live:
            return False, "Confirm ephemeral RAM-only update on Live USB before installing"

        async with self._op_lock:
            cached = self._cached_release
            if not cached or not is_newer_version(str(cached.get("version") or ""), self.current_version):
                return False, "No newer release is currently available"
            self.busy = True
            self._notify()
            try:
                return await asyncio.to_thread(self._install_sync, dict(cached), install_mode)
            finally:
                self.busy = False
                self._notify()

    def _rollback_sync(self, install_mode: str) -> Tuple[bool, str]:
        has_backup, prev_ver = self._read_rollback_meta()
        if not has_backup:
            return False, "No rollback backup available"
        try:
            self._set_progress("installing", 40, f"Restoring backup v{prev_ver}...")
            self._restore_from_backup()
            self._set_progress("installing", 80, "Verifying restored installation...")
            ok_smoke, smoke_out = self._run_smoke_test()
            if not ok_smoke:
                raise RuntimeError(f"Rollback smoke test failed: {smoke_out}")
            if install_mode == "systemd":
                self._set_progress("restarting", 100, f"Restored v{prev_ver} — restarting JackTrace...")
                self._schedule_restart(install_mode)
            else:
                self._set_progress("idle", 100, f"Restored v{prev_ver} — restart JackTrace to activate")
            return True, f"Restored v{prev_ver}"
        except Exception as exc:
            msg = str(exc)[:260]
            self._set_progress("error", 0, "Rollback failed", error=msg)
            return False, msg

    async def rollback_update(
        self,
        demo_mode: bool = False,
        overlayfs_active: bool = False,
    ) -> Tuple[bool, str]:
        if self._op_lock.locked():
            return False, "An update operation is already in progress"
        install_mode, can_install, block_reason = detect_install_environment(
            self.app_dir, demo_mode=demo_mode, overlayfs_active=overlayfs_active
        )
        if not can_install:
            return False, block_reason or "Rollback is not available in this environment"
        async with self._op_lock:
            self.busy = True
            self._notify()
            try:
                return await asyncio.to_thread(self._rollback_sync, install_mode)
            finally:
                self.busy = False
                self._notify()

    def snapshot(
        self,
        demo_mode: bool = False,
        overlayfs_active: bool = False,
    ) -> UpdateState:
        install_mode, can_install, block_reason = detect_install_environment(
            self.app_dir, demo_mode=demo_mode, overlayfs_active=overlayfs_active
        )
        cached = self._cached_release or {}
        latest_ver = str(cached.get("version") or "")
        update_avail = bool(latest_ver and is_newer_version(latest_ver, self.current_version))
        rollback_avail, rollback_ver = self._read_rollback_meta()

        last_checked_disp = None
        if self._last_checked_iso:
            ts = _parse_iso_ts(self._last_checked_iso)
            if ts is not None:
                last_checked_disp = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            else:
                last_checked_disp = self._last_checked_iso

        return UpdateState(
            current_version=self.current_version,
            repo=self.repo,
            install_mode=install_mode,
            can_install=can_install,
            install_block_reason=block_reason,
            auto_check=self.auto_check,
            include_prereleases=self.include_prereleases,
            check_interval_hours=self.check_interval_hours,
            stage=self.stage,
            busy=self.busy,
            progress_pct=self.progress_pct,
            status_detail=self.status_detail,
            error=self.error,
            last_checked_at=last_checked_disp,
            update_available=update_avail,
            latest_version=latest_ver,
            latest_tag=str(cached.get("tag_name") or ""),
            is_prerelease=bool(cached.get("is_prerelease", False)),
            release_title=str(cached.get("title") or ""),
            release_notes=str(cached.get("notes") or ""),
            published_at=cached.get("published_at") or None,
            release_url=str(cached.get("html_url") or ""),
            asset_name=str(cached.get("asset_name") or ""),
            asset_size_bytes=int(cached.get("asset_size_bytes") or 0),
            rollback_available=rollback_avail,
            rollback_version=rollback_ver,
        )
