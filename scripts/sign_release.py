#!/usr/bin/env python3
"""Offline Ed25519 OTA release signing & Vaultwarden/Bitwarden CLI helper for JackTrace.

Usage examples:
  1. Generate a new Ed25519 keypair and store the private key directly in Vaultwarden/Bitwarden:
       python scripts/sign_release.py keygen --bw-item jacktrace-ota-signing-key

  2. Sign a Draft GitHub Release and publish it:
       python scripts/sign_release.py sign v2.1.6 --bw-item jacktrace-ota-signing-key

  3. Verify a local tarball + signature file:
       python scripts/sign_release.py verify dist/jacktrace-v2.1.6.tar.gz dist/jacktrace-v2.1.6.tar.gz.sig

Security notes:
  - Private keys are never printed to stdout/stderr or written unencrypted to disk.
  - When using --bw-item, the Bitwarden CLI ('bw') is unlocked interactively if needed
    and immediately re-locked in a finally block after reading or saving the key.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.updater import (
    ALLOWED_DOWNLOAD_HOSTS,
    OTA_SIG_FORMAT,
    build_ota_sign_payload,
    compute_file_sha256,
    parse_sha256_text,
    validate_asset_name,
    verify_release_signature,
)
from app.version import _REPO_RE, get_github_repo, get_ota_public_keys, parse_semver

_GH_ALLOWED_HOSTS = ALLOWED_DOWNLOAD_HOSTS | {"uploads.github.com"}

BW_PRIV_FIELD = "OTA_SIGNING_PRIVATE_KEY"
BW_PUB_FIELD = "OTA_SIGNING_PUBLIC_KEY"
BW_KEYID_FIELD = "OTA_SIGNING_KEY_ID"


def _format_public_key(priv: Ed25519PrivateKey) -> Tuple[str, str]:
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(raw_pub).hexdigest()[:16]
    pub_str = "ed25519:" + base64.b64encode(raw_pub).decode("ascii")
    return pub_str, key_id


def _encode_private_key_raw(priv: Ed25519PrivateKey) -> str:
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return "ed25519-priv:" + base64.b64encode(raw_priv).decode("ascii")


def _load_private_key_from_string(secret_str: str, passphrase: Optional[bytes] = None) -> Ed25519PrivateKey:
    clean = (secret_str or "").strip()
    if clean.startswith("ed25519-priv:"):
        raw = base64.b64decode(clean[len("ed25519-priv:") :].strip(), validate=True)
        if len(raw) != 32:
            raise ValueError(f"Expected 32-byte raw Ed25519 private key (got {len(raw)})")
        return Ed25519PrivateKey.from_private_bytes(raw)
    if "BEGIN " in clean:
        key = serialization.load_pem_private_key(clean.encode("utf-8"), password=passphrase)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("PEM file does not contain an Ed25519 private key")
        return key
    # Fallback: raw base64 32-byte seed
    raw = base64.b64decode(clean, validate=True)
    if len(raw) != 32:
        raise ValueError("Unrecognized Ed25519 private key format")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _find_bw() -> str:
    bw = shutil.which("bw")
    if not bw:
        raise RuntimeError(
            "Bitwarden CLI ('bw') not found on PATH. Install it (e.g. 'winget install Bitwarden.CLI') "
            "or use --key-file instead."
        )
    return bw


def _bw_unlock_session(bw: str) -> Tuple[str, bool]:
    """Return (session_token, should_lock_on_exit)."""
    existing = (os.getenv("BW_SESSION") or "").strip()
    if existing:
        return existing, False

    proc = subprocess.run([bw, "status"], capture_output=True, text=True, check=False)
    status = {}
    try:
        status = json.loads(proc.stdout or "{}")
    except ValueError:
        pass

    state = status.get("status")
    if state == "unauthenticated":
        print("Bitwarden CLI is logged out. Run 'bw login' first.", file=sys.stderr)
        raise RuntimeError("Bitwarden CLI is unauthenticated")

    print("Unlocking Vaultwarden/Bitwarden via 'bw unlock'...", file=sys.stderr)
    unlock_proc = subprocess.run([bw, "unlock", "--raw"], stdout=subprocess.PIPE, text=True, check=False)
    session = (unlock_proc.stdout or "").strip()
    if unlock_proc.returncode != 0 or not session:
        raise RuntimeError("Vaultwarden/Bitwarden unlock failed or cancelled")
    return session, True


def _bw_lock(bw: str) -> None:
    try:
        subprocess.run([bw, "lock"], capture_output=True, check=False)
    except OSError:
        pass


def _bw_load_private_key(item_name: str) -> Ed25519PrivateKey:
    bw = _find_bw()
    session, should_lock = _bw_unlock_session(bw)
    bw_env = {**os.environ, "BW_SESSION": session}
    try:
        subprocess.run([bw, "sync"], env=bw_env, capture_output=True, check=False)
        proc = subprocess.run(
            [bw, "get", "item", item_name],
            env=bw_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Could not find Vaultwarden item '{item_name}'")
        item = json.loads(proc.stdout)
        for fld in item.get("fields") or []:
            if str(fld.get("name") or "").strip() == BW_PRIV_FIELD and fld.get("value"):
                return _load_private_key_from_string(str(fld["value"]))
        notes = str(item.get("notes") or "").strip()
        if notes:
            return _load_private_key_from_string(notes)
        raise RuntimeError(f"Vaultwarden item '{item_name}' has no '{BW_PRIV_FIELD}' field")
    finally:
        if should_lock:
            _bw_lock(bw)


def _bw_save_keypair(
    item_name: str,
    priv_encoded: str,
    pub_str: str,
    key_id: str,
    folder_name: Optional[str] = None,
    force: bool = False,
) -> None:
    bw = _find_bw()
    session, should_lock = _bw_unlock_session(bw)
    bw_env = {**os.environ, "BW_SESSION": session}
    try:
        subprocess.run([bw, "sync"], env=bw_env, capture_output=True, check=False)

        # Check if item already exists
        chk = subprocess.run(
            [bw, "get", "item", item_name],
            env=bw_env,
            capture_output=True,
            text=True,
            check=False,
        )
        existing_item = None
        if chk.returncode == 0:
            existing_item = json.loads(chk.stdout)
            if not force:
                raise RuntimeError(
                    f"Vaultwarden item '{item_name}' already exists. Re-run with --force to overwrite it."
                )

        folder_id = None
        if folder_name:
            flist = subprocess.run(
                [bw, "list", "folders"],
                env=bw_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if flist.returncode == 0:
                for f in json.loads(flist.stdout or "[]"):
                    if str(f.get("name") or "") == folder_name:
                        folder_id = f.get("id")
                        break
            if not folder_id:
                raise RuntimeError(f"Vaultwarden folder '{folder_name}' not found")

        fields = [
            {"name": BW_PRIV_FIELD, "value": priv_encoded, "type": 1},  # 1 = Hidden
            {"name": BW_PUB_FIELD, "value": pub_str, "type": 0},       # 0 = Text
            {"name": BW_KEYID_FIELD, "value": key_id, "type": 0},
        ]

        if existing_item is not None:
            existing_item["fields"] = fields
            if folder_id is not None:
                existing_item["folderId"] = folder_id
            payload_b64 = base64.b64encode(json.dumps(existing_item).encode("utf-8")).decode("ascii")
            res = subprocess.run(
                [bw, "edit", "item", existing_item["id"]],
                env=bw_env,
                input=payload_b64,
                capture_output=True,
                text=True,
                check=False,
            )
        else:
            tmpl_proc = subprocess.run(
                [bw, "get", "template", "item"],
                env=bw_env,
                capture_output=True,
                text=True,
                check=True,
            )
            item = json.loads(tmpl_proc.stdout)
            item["type"] = 2  # Secure Note
            item["name"] = item_name
            item["folderId"] = folder_id
            item["secureNote"] = {"type": 0}
            item["notes"] = "JackTrace offline OTA Ed25519 release signing keypair."
            item["fields"] = fields
            payload_b64 = base64.b64encode(json.dumps(item).encode("utf-8")).decode("ascii")
            res = subprocess.run(
                [bw, "create", "item"],
                env=bw_env,
                input=payload_b64,
                capture_output=True,
                text=True,
                check=False,
            )

        if res.returncode != 0:
            raise RuntimeError(f"Failed to save keypair to Vaultwarden: {(res.stderr or res.stdout).strip()[:200]}")
    finally:
        if should_lock:
            _bw_lock(bw)


def _get_github_token() -> str:
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = (os.getenv(env_key) or "").strip()
        if val:
            return val
    proc = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=github.com\n\n",
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            if line.startswith("password="):
                tok = line.split("=", 1)[1].strip()
                if tok:
                    return tok
    raise RuntimeError(
        "No GitHub token found. Set GITHUB_TOKEN or sign in with Git Credential Manager for github.com."
    )


def _validate_gh_url(url: str) -> str:
    clean = (url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"GitHub URL must use https:// (got '{parsed.scheme}')")
    host = (parsed.hostname or "").lower()
    if host not in _GH_ALLOWED_HOSTS:
        raise ValueError(f"GitHub URL host '{host}' is not allowlisted")
    return clean


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS + GitHub host allowlist and strip Authorization on cross-host redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        _validate_gh_url(abs_url)
        new_req = super().redirect_request(req, fp, code, msg, headers, abs_url)
        if new_req is not None:
            orig_host = (urllib.parse.urlparse(req.full_url).hostname or "").lower()
            next_host = (urllib.parse.urlparse(new_req.full_url).hostname or "").lower()
            if orig_host != next_host:
                new_req.remove_header("Authorization")
        return new_req


def _build_gh_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_SafeGitHubRedirectHandler())


def _gh_api_json(method: str, url: str, token: str, body: Optional[Dict[str, Any]] = None) -> Any:
    _validate_gh_url(url)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "JackTrace-Release-Signer/1.0",
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with _build_gh_opener().open(req, timeout=30.0) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def _gh_download_asset(asset_api_url: str, token: str, dest: Path) -> None:
    _validate_gh_url(asset_api_url)
    req = urllib.request.Request(
        asset_api_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/octet-stream",
            "User-Agent": "JackTrace-Release-Signer/1.0",
        },
        method="GET",
    )
    with _build_gh_opener().open(req, timeout=120.0) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)


def _gh_upload_asset(upload_url_template: str, asset_name: str, content: bytes, token: str) -> Dict[str, Any]:
    base_upload = upload_url_template.split("{", 1)[0]
    url = f"{base_upload}?name={urllib.parse.quote(asset_name)}"
    _validate_gh_url(url)
    req = urllib.request.Request(
        url,
        data=content,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "JackTrace-Release-Signer/1.0",
        },
        method="POST",
    )
    with _build_gh_opener().open(req, timeout=60.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def create_signature_document(priv: Ed25519PrivateKey, asset_name: str, file_sha256: str) -> str:
    _, key_id = _format_public_key(priv)
    payload = build_ota_sign_payload(asset_name, file_sha256)
    sig_bytes = priv.sign(payload)
    doc = {
        "format": OTA_SIG_FORMAT,
        "alg": "ed25519",
        "key_id": key_id,
        "asset": asset_name,
        "sha256": file_sha256.lower(),
        "signature": base64.b64encode(sig_bytes).decode("ascii"),
    }
    return json.dumps(doc, indent=2) + "\n"


def _cmd_keygen(args: argparse.Namespace) -> int:
    if not args.bw_item and not args.out_key:
        print("ERROR: Specify --bw-item <name> (recommended) and/or --out-key <path>.", file=sys.stderr)
        return 2

    priv = Ed25519PrivateKey.generate()
    pub_str, key_id = _format_public_key(priv)

    if args.bw_item:
        priv_encoded = _encode_private_key_raw(priv)
        _bw_save_keypair(
            item_name=args.bw_item,
            priv_encoded=priv_encoded,
            pub_str=pub_str,
            key_id=key_id,
            folder_name=args.bw_folder,
            force=args.force,
        )
        print(f"Saved private signing key securely to Vaultwarden item '{args.bw_item}' (key_id={key_id}).")

    if args.out_key:
        out_path = Path(args.out_key)
        if out_path.exists() and not args.force:
            raise RuntimeError(f"Key file already exists: {out_path} (use --force to overwrite)")
        pw1 = getpass.getpass("Enter passphrase to encrypt private key PEM (min 12 chars): ")
        pw2 = getpass.getpass("Confirm passphrase: ")
        if len(pw1) < 12:
            raise RuntimeError("Passphrase must be at least 12 characters")
        if pw1 != pw2:
            raise RuntimeError("Passphrases did not match")
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(pw1.encode("utf-8")),
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if args.force else os.O_EXCL)
        fd = os.open(str(out_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        print(f"Saved passphrase-encrypted private key to {out_path}")

    print("\nPublic key (safe to commit into app/version.py -> OTA_TRUSTED_PUBLIC_KEYS):")
    print(f'    "{pub_str}",')
    print(f"Key ID: {key_id}")
    return 0


def _load_signing_key(args: argparse.Namespace) -> Ed25519PrivateKey:
    bw_item = args.bw_item or (os.getenv("JACKTRACE_BW_ITEM") or "").strip()
    if bw_item:
        return _bw_load_private_key(bw_item)
    if args.key_file:
        raw = Path(args.key_file).read_text(encoding="utf-8")
        pw = getpass.getpass("Enter private key passphrase: ").encode("utf-8")
        return _load_private_key_from_string(raw, passphrase=pw)
    env_key = (os.getenv("JACKTRACE_OTA_SIGNING_KEY") or "").strip()
    if env_key:
        return _load_private_key_from_string(env_key)
    raise RuntimeError(
        "No signing key source specified. Pass --bw-item <item>, --key-file <pem>, or set JACKTRACE_OTA_SIGNING_KEY."
    )


def _cmd_sign(args: argparse.Namespace) -> int:
    tag = args.tag.strip()
    if not tag.startswith("v"):
        tag = "v" + tag
    if parse_semver(tag) is None:
        raise ValueError(f"Invalid SemVer release tag: {tag!r}")
    expected_tar = validate_asset_name(f"jacktrace-{tag}.tar.gz")

    repo = (args.repo or get_github_repo()).strip()
    if not _REPO_RE.match(repo):
        raise ValueError(f"Invalid GitHub repository slug: {repo!r}")
    _, repo_name = repo.split("/", 1)
    if ".." in repo_name or repo_name.startswith(".") or repo_name.endswith("."):
        raise ValueError(f"Invalid GitHub repository slug: {repo!r}")

    token = _get_github_token()

    # Paginate releases (includes drafts when authenticated with contents:write)
    target_rel = None
    for page in range(1, 11):
        releases = _gh_api_json(
            "GET", f"https://api.github.com/repos/{repo}/releases?per_page=100&page={page}", token
        )
        if not isinstance(releases, list) or not releases:
            break
        for rel in releases:
            if str(rel.get("tag_name") or "") == tag:
                target_rel = rel
                break
        if target_rel is not None or len(releases) < 100:
            break
    if target_rel is None:
        raise RuntimeError(f"No GitHub release (draft or published) found for tag '{tag}' in {repo}")

    assets = target_rel.get("assets") or []
    expected_sha = f"{expected_tar}.sha256"
    expected_sig = f"{expected_tar}.sig"

    tar_asset = next((a for a in assets if a.get("name") == expected_tar), None)
    sha_asset = next((a for a in assets if a.get("name") == expected_sha), None)
    existing_sig = next((a for a in assets if a.get("name") == expected_sig), None)

    if not tar_asset or not sha_asset:
        raise RuntimeError(f"Release '{tag}' is missing {expected_tar} or {expected_sha}")
    if existing_sig and not target_rel.get("draft"):
        raise RuntimeError(f"Published release '{tag}' already has {expected_sig} — refusing to overwrite")

    with tempfile.TemporaryDirectory(prefix="jt_sign_") as td:
        tmp = Path(td)
        tar_path = tmp / expected_tar
        sha_path = tmp / expected_sha

        print(f"Downloading {expected_tar} and {expected_sha} from {repo} ({'DRAFT' if target_rel.get('draft') else 'published'})...")
        _gh_download_asset(tar_asset["url"], token, tar_path)
        _gh_download_asset(sha_asset["url"], token, sha_path)

        expected_hex = parse_sha256_text(sha_path.read_text(encoding="utf-8"), expected_filename=expected_tar)
        actual_hex = compute_file_sha256(tar_path)
        if actual_hex != expected_hex:
            raise RuntimeError(f"SHA-256 mismatch! Expected {expected_hex}, got {actual_hex}")
        print(f"SHA-256 verified: {actual_hex}")

    priv = _load_signing_key(args)
    sig_text = create_signature_document(priv, expected_tar, actual_hex)

    trusted_keys = get_ota_public_keys()
    if trusted_keys and not args.skip_pubkey_check:
        verified_kid = verify_release_signature(sig_text, expected_tar, actual_hex, trusted_keys)
        print(f"Self-verified signature against app/version.py OTA_TRUSTED_PUBLIC_KEYS (key_id={verified_kid}).")
    elif not trusted_keys:
        print("WARNING: app/version.py OTA_TRUSTED_PUBLIC_KEYS is empty — add the public key before shipping!", file=sys.stderr)

    if existing_sig and target_rel.get("draft"):
        _gh_api_json("DELETE", existing_sig["url"], token)

    print(f"Uploading {expected_sig}...")
    _gh_upload_asset(target_rel["upload_url"], expected_sig, sig_text.encode("utf-8"), token)

    if target_rel.get("draft") and not args.keep_draft:
        print(f"Publishing release {tag}...")
        pub = _gh_api_json(
            "PATCH",
            f"https://api.github.com/repos/{repo}/releases/{target_rel['id']}",
            token,
            body={"draft": False},
        )
        print(f"Published: {pub.get('html_url')}")
    else:
        print(f"Signed release {tag} (draft={bool(target_rel.get('draft'))}).")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    tar_path = Path(args.tarball)
    sig_path = Path(args.sig_file)
    actual_hex = compute_file_sha256(tar_path)
    sig_text = sig_path.read_text(encoding="utf-8")
    keys = (args.pubkey,) if args.pubkey else get_ota_public_keys()
    kid = verify_release_signature(sig_text, tar_path.name, actual_hex, keys)
    print(f"VALID signature for {tar_path.name} (sha256={actual_hex[:16]}..., key_id={kid})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="JackTrace offline OTA Ed25519 release signing tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("keygen", help="Generate a new Ed25519 OTA signing keypair")
    p_gen.add_argument("--bw-item", help="Store private key directly into this Vaultwarden/Bitwarden item name")
    p_gen.add_argument("--bw-folder", help="Optional Vaultwarden/Bitwarden folder name")
    p_gen.add_argument("--out-key", help="Optional local path for passphrase-encrypted PKCS#8 PEM private key")
    p_gen.add_argument("--force", action="store_true", help="Overwrite existing Vaultwarden item or key file")
    p_gen.set_defaults(func=_cmd_keygen)

    p_sign = sub.add_parser("sign", help="Download a GitHub release tarball, sign it offline, upload .sig, and publish")
    p_sign.add_argument("tag", help="Release tag (e.g. v2.1.6)")
    p_sign.add_argument("--repo", help="GitHub owner/repo override (defaults to app/version.py)")
    p_sign.add_argument("--bw-item", help="Vaultwarden/Bitwarden item name holding OTA_SIGNING_PRIVATE_KEY")
    p_sign.add_argument("--key-file", help="Path to local passphrase-encrypted Ed25519 PEM private key")
    p_sign.add_argument("--keep-draft", action="store_true", help="Upload .sig without publishing the draft release")
    p_sign.add_argument("--skip-pubkey-check", action="store_true", help="Skip checking against app/version.py keys")
    p_sign.set_defaults(func=_cmd_sign)

    p_ver = sub.add_parser("verify", help="Verify a local .tar.gz against a .sig file")
    p_ver.add_argument("tarball", help="Path to jacktrace-v*.tar.gz")
    p_ver.add_argument("sig_file", help="Path to jacktrace-v*.tar.gz.sig")
    p_ver.add_argument("--pubkey", help="Override public key (ed25519:<base64>)")
    p_ver.set_defaults(func=_cmd_verify)

    args = parser.parse_args()
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
