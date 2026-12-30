import os
import re
from typing import Optional, Tuple, Union

APP_VERSION = "2.1.7"
DEFAULT_GITHUB_REPO = "R-j-walker/jacktrace"

# Trusted Ed25519 public keys for offline OTA release signature verification.
# Format: "ed25519:<base64-encoded-32-byte-raw-public-key>"
# Keep old + new keys in this tuple during a key-rotation release.
OTA_TRUSTED_PUBLIC_KEYS: Tuple[str, ...] = (
    "ed25519:Kaom61zYjuxpVhMzA5ViJnGiGNSRmyEu+tcvomQXyec=",
)

_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}$")
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
_OTA_PUBKEY_RE = re.compile(r"^ed25519:[A-Za-z0-9+/=]{43,44}$")

PreReleasePart = Union[Tuple[int, int], Tuple[int, str]]
SemverTuple = Tuple[int, int, int, int, Tuple[PreReleasePart, ...]]


def get_ota_public_keys() -> Tuple[str, ...]:
    """Return trusted Ed25519 public keys for OTA verification, honoring NETTESTER_OTA_PUBKEYS."""
    override = (os.getenv("NETTESTER_OTA_PUBKEYS") or "").strip()
    if override:
        keys = tuple(k.strip() for k in override.split(",") if _OTA_PUBKEY_RE.fullmatch(k.strip()))
        if keys:
            return keys
    return OTA_TRUSTED_PUBLIC_KEYS


def get_github_repo() -> str:
    """Return the GitHub owner/repo slug for release checks, honoring NETTESTER_UPDATE_REPO."""
    override = (os.getenv("NETTESTER_UPDATE_REPO") or "").strip()
    if override and _REPO_RE.match(override):
        owner, repo = override.split("/", 1)
        if ".." not in repo and not repo.startswith(".") and not repo.endswith("."):
            return override
    return DEFAULT_GITHUB_REPO


def normalize_version(tag_or_ver: str) -> str:
    """Strip whitespace and a single leading 'v' from a version or tag string."""
    clean = (tag_or_ver or "").strip()
    if clean.startswith(("v", "V")) and len(clean) > 1 and clean[1].isdigit():
        return clean[1:]
    return clean


def parse_semver(tag_or_ver: str) -> Optional[SemverTuple]:
    """Parse strict SemVer (e.g. 'v2.1.0', '2.2.0-rc.1') while rejecting tags like 'os-latest'."""
    clean = (tag_or_ver or "").strip()
    match = _SEMVER_RE.match(clean)
    if not match:
        return None
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre_raw = match.group(4)
    if not pre_raw:
        return (major, minor, patch, 1, ())
    parts: list[PreReleasePart] = []
    for ident in pre_raw.split("."):
        if not ident:
            return None
        if ident.isdigit():
            parts.append((0, int(ident)))
        else:
            parts.append((1, ident.lower()))
    return (major, minor, patch, 0, tuple(parts))


def is_prerelease_version(tag_or_ver: str) -> bool:
    """Return True when the parsed SemVer string includes a pre-release suffix."""
    parsed = parse_semver(tag_or_ver)
    return parsed is not None and parsed[3] == 0


def is_newer_version(candidate: str, current: str) -> bool:
    """Return True when candidate is a strictly newer SemVer version than current."""
    cand_parsed = parse_semver(candidate)
    curr_parsed = parse_semver(current)
    if cand_parsed is None or curr_parsed is None:
        return False
    return cand_parsed > curr_parsed
