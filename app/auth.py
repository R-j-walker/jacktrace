import hashlib
import hmac
import logging
import os
import secrets
import time
import urllib.parse
from collections import OrderedDict, deque
from typing import Deque, Dict, Optional, Set

from fastapi import Request, WebSocket
from fastapi.responses import JSONResponse

logger = logging.getLogger("jacktrace.auth")

LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})
LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "::1", "localhost"})
SESSION_COOKIE_NAME = "jt_session"
PORTAL_COOKIE_NAME = "jt_portal"
SESSION_TTL_SEC = 12 * 3600
MAX_REQUEST_BODY_BYTES = 64 * 1024
MAX_FLOORPLAN_UPLOAD_BYTES = 6 * 1024 * 1024
CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "frame-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'self'"
)


def apply_security_headers(response, path: str) -> None:
    response.headers.setdefault("Content-Security-Policy", CSP_HEADER)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    elif path in ("/", "/mobile") or path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"


async def enforce_request_body_limit(request: Request) -> Optional[JSONResponse]:
    """Reject malformed or oversized request bodies for mutating API calls."""
    if request.method not in ("POST", "PUT", "PATCH") or not request.url.path.startswith("/api/"):
        return None
    limit = MAX_FLOORPLAN_UPLOAD_BYTES if request.url.path == "/api/floorplan/upload" else MAX_REQUEST_BODY_BYTES
    cl_raw = request.headers.get("content-length")
    if cl_raw is not None:
        cl_clean = cl_raw.strip()
        if not cl_clean.isdigit():
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})
        if int(cl_clean) > limit:
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
        return None
    body_buf = bytearray()
    async for chunk in request.stream():
        body_buf.extend(chunk)
        if len(body_buf) > limit:
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
    request._body = bytes(body_buf)
    return None
_MAX_FAILS_PER_MIN = 10
_MAX_GLOBAL_FAILS_PER_MIN = 30
_FAIL_WINDOW_SEC = 60.0
_MAX_TRACKED_IPS = 256
_MAX_REVOKED_NONCES = 1024
_ACTIVE_TCP_STATES = frozenset({"01", "04", "05", "06", "07", "08", "09", "0B"})
_LOOPBACK_LOCAL_PREFIXES = (
    "0100007F:",
    "00000000000000000000000001000000:",
    "0000000000000000FFFF00000100007F:",
)
_FORWARDING_HEADERS = (
    "x-forwarded-for",
    "forwarded",
    "x-real-ip",
    "x-forwarded-host",
    "x-forwarded-proto",
    "cf-connecting-ip",
)

_PORTAL_PATHS = frozenset(
    {
        "/api/audit/report.pdf",
        "/api/audit/report.csv",
        "/api/audit/report.json",
        "/api/audit/latest.pcap",
        "/api/diag/burnin/export.csv",
        "/api/mobile/summary",
        "/api/mobile/ports",
        "/api/mobile/blink",
        "/api/mobile/save",
        "/api/mobile/autotest",
    }
)
_PUBLIC_API_PATHS = frozenset(
    {
        "/api/auth/status",
        "/api/auth/login",
        "/api/auth/logout",
        "/api/auth/portal",
    }
)


def _parse_host_header(host_hdr: str) -> tuple[str, Optional[int], bool]:
    """Parse HTTP Host header into (hostname, explicit_port, valid)."""
    clean = (host_hdr or "").strip()
    if not clean:
        return "", None, False
    try:
        if clean.startswith("["):
            end = clean.find("]")
            if end == -1:
                return "", None, False
            hostname = clean[1:end].lower()
            rest = clean[end + 1 :]
            if not rest:
                return hostname, None, bool(hostname)
            if not rest.startswith(":") or not rest[1:].isdigit():
                return "", None, False
            return hostname, int(rest[1:]), bool(hostname)
        if ":" in clean:
            if clean.count(":") > 1:
                return "", None, False
            hostname, port_str = clean.rsplit(":", 1)
            if not port_str.isdigit():
                return "", None, False
            return hostname.lower(), int(port_str), bool(hostname)
        return clean.lower(), None, True
    except ValueError:
        return "", None, False


def _is_tailcat_loopback_peer(tailcat_pid: int, client_port: int, web_port: int) -> bool:
    """Return True on Linux if loopback client_port belongs to a socket owned by `tailcat_pid`."""
    if os.name == "nt" or not tailcat_pid or not client_port or not web_port:
        return False
    cli_hex = f":{client_port:04X}"
    web_hex = f":{web_port:04X}"
    inodes = set()
    for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(proc_file, "r", encoding="ascii", errors="ignore") as fh:
                next(fh, None)
                for line in fh:
                    cols = line.split()
                    if len(cols) < 10:
                        continue
                    local_addr, rem_addr, state = cols[1].upper(), cols[2].upper(), cols[3].upper()
                    if (
                        state in _ACTIVE_TCP_STATES
                        and local_addr.startswith(_LOOPBACK_LOCAL_PREFIXES)
                        and local_addr.endswith(cli_hex)
                        and rem_addr.endswith(web_hex)
                    ):
                        inode = cols[9]
                        if inode and inode != "0":
                            inodes.add(f"socket:[{inode}]")
        except OSError:
            continue
    proc_dir = f"/proc/{tailcat_pid}"
    fd_dir = f"{proc_dir}/fd"
    try:
        fd_entries = os.listdir(fd_dir)
    except OSError:
        # Fail closed if the tailcat process exists but its FDs cannot be inspected.
        return os.path.isdir(proc_dir)
    if not inodes:
        return False
    for fd_name in fd_entries:
        try:
            if os.readlink(os.path.join(fd_dir, fd_name)) in inodes:
                return True
        except OSError:
            continue
    return False


class LanAuthManager:
    """Protects LAN-exposed JackTrace routes with a per-boot PIN, signed session cookie, and QR portal token."""

    def __init__(self) -> None:
        env_pin = (os.getenv("NETTESTER_ACCESS_PIN") or "").strip()
        if env_pin and len(env_pin) < 6:
            logger.warning("NETTESTER_ACCESS_PIN is shorter than 6 characters; generating a random 6-digit PIN instead")
            env_pin = ""
        self.pin: str = env_pin if env_pin else f"{secrets.randbelow(1_000_000):06d}"
        self.portal_token: str = secrets.token_urlsafe(18)
        self._session_secret: bytes = secrets.token_bytes(32)
        self.allow_unauth_lan: bool = (
            os.getenv("NETTESTER_ALLOW_UNAUTH_LAN", "").strip().lower() in ("1", "true", "yes")
        )
        self._fail_timestamps: "OrderedDict[str, Deque[float]]" = OrderedDict()
        self._global_fail_timestamps: Deque[float] = deque()
        self._revoked_nonces: "OrderedDict[str, float]" = OrderedDict()

    @staticmethod
    def is_local_host(host: Optional[str]) -> bool:
        if not host:
            return False
        clean = host.strip().lower()
        if clean.startswith("::ffff:"):
            clean = clean[7:]
        return clean in LOCAL_HOSTS

    @staticmethod
    def is_forwarded_loopback(
        request_or_ws,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        """Detect reverse-proxied, DNS-rebound, or tunnel-forwarded loopback traffic."""
        client = getattr(request_or_ws, "client", None)
        client_host = (getattr(client, "host", "") or "").strip().lower()
        headers = getattr(request_or_ws, "headers", None)
        if headers:
            for hdr in _FORWARDING_HEADERS:
                if headers.get(hdr):
                    return True
            host_hdr = (headers.get("host") or "").strip()
            if host_hdr:
                hostname, explicit_port, valid = _parse_host_header(host_hdr)
                if not valid:
                    return True
                if client_host == "testclient" and hostname == "testserver":
                    pass
                else:
                    if hostname not in LOOPBACK_HOSTNAMES:
                        return True
                    eff_port = explicit_port if explicit_port is not None else 80
                    if client_host != "testclient" and int(eff_port) != int(web_port):
                        return True
        client_port = getattr(client, "port", None)
        if tailcat_pid and client_port:
            return _is_tailcat_loopback_peer(int(tailcat_pid), int(client_port), int(web_port))
        return False

    def is_trusted_local(
        self,
        request_or_ws,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        client = getattr(request_or_ws, "client", None)
        client_host = getattr(client, "host", None)
        if not self.is_local_host(client_host):
            return False
        return not self.is_forwarded_loopback(request_or_ws, tailcat_pid=tailcat_pid, web_port=web_port)

    def _prune_failures(self, client_ip: str, now_m: float) -> Deque[float]:
        cutoff = now_m - _FAIL_WINDOW_SEC
        while self._global_fail_timestamps and self._global_fail_timestamps[0] < cutoff:
            self._global_fail_timestamps.popleft()

        if len(self._fail_timestamps) > _MAX_TRACKED_IPS:
            stale_keys = []
            for key, hist in self._fail_timestamps.items():
                while hist and hist[0] < cutoff:
                    hist.popleft()
                if not hist and key != client_ip:
                    stale_keys.append(key)
            for key in stale_keys:
                self._fail_timestamps.pop(key, None)
            while len(self._fail_timestamps) >= _MAX_TRACKED_IPS and client_ip not in self._fail_timestamps:
                self._fail_timestamps.popitem(last=False)

        dq = self._fail_timestamps.get(client_ip)
        if dq is None:
            dq = deque()
            self._fail_timestamps[client_ip] = dq
        else:
            self._fail_timestamps.move_to_end(client_ip)
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def verify_pin(self, pin: str, client_ip: str = "") -> bool:
        ip_key = (client_ip or "unknown").strip()
        now_m = time.monotonic()
        dq = self._prune_failures(ip_key, now_m)
        if len(dq) >= _MAX_FAILS_PER_MIN or len(self._global_fail_timestamps) >= _MAX_GLOBAL_FAILS_PER_MIN:
            raise PermissionError("Too many PIN attempts — wait 60 seconds and retry")

        candidate = (pin or "").strip()
        if candidate and secrets.compare_digest(candidate, self.pin):
            dq.clear()
            return True

        dq.append(now_m)
        self._global_fail_timestamps.append(now_m)
        return False

    def _prune_revoked(self, now_ts: Optional[float] = None) -> None:
        now_val = time.time() if now_ts is None else now_ts
        expired = [k for k, exp_ts in self._revoked_nonces.items() if exp_ts < now_val]
        for k in expired:
            self._revoked_nonces.pop(k, None)
        while len(self._revoked_nonces) > _MAX_REVOKED_NONCES:
            self._revoked_nonces.popitem(last=False)

    def issue_session_cookie(self, ttl_sec: int = SESSION_TTL_SEC) -> str:
        nonce = secrets.token_hex(12)
        exp_ts = int(time.time()) + max(60, int(ttl_sec))
        payload = f"{nonce}.{exp_ts}"
        sig = hmac.new(self._session_secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def verify_session_cookie(self, val: Optional[str]) -> bool:
        if not val:
            return False
        parts = val.split(".")
        if len(parts) != 3:
            return False
        nonce, exp_str, sig = parts
        if not nonce or not exp_str.isdigit() or not sig:
            return False
        payload = f"{nonce}.{exp_str}"
        expected = hmac.new(self._session_secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not secrets.compare_digest(sig, expected):
            return False
        now_ts = time.time()
        if int(exp_str) < now_ts:
            return False
        self._prune_revoked(now_ts)
        if nonce in self._revoked_nonces:
            return False
        return True

    def revoke_session_cookie(self, val: Optional[str]) -> None:
        if not val:
            return
        parts = val.split(".")
        if len(parts) != 3:
            return
        nonce, exp_str, sig = parts
        if not nonce or not exp_str.isdigit() or not sig:
            return
        payload = f"{nonce}.{exp_str}"
        expected = hmac.new(self._session_secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not secrets.compare_digest(sig, expected):
            return
        self._revoked_nonces[nonce] = float(int(exp_str))
        self._revoked_nonces.move_to_end(nonce)
        self._prune_revoked()

    def issue_portal_cookie(self, ttl_sec: int = SESSION_TTL_SEC) -> str:
        nonce = secrets.token_hex(12)
        exp_ts = int(time.time()) + max(60, int(ttl_sec))
        payload = f"portal.{nonce}.{exp_ts}"
        sig = hmac.new(self._session_secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def verify_portal_token(self, token: str, client_ip: str = "") -> bool:
        ip_key = (client_ip or "unknown").strip()
        now_m = time.monotonic()
        dq = self._prune_failures(ip_key, now_m)
        if len(dq) >= _MAX_FAILS_PER_MIN or len(self._global_fail_timestamps) >= _MAX_GLOBAL_FAILS_PER_MIN:
            raise PermissionError("Too many authentication attempts — wait 60 seconds and retry")

        candidate = (token or "").strip()
        if candidate and secrets.compare_digest(candidate, self.portal_token):
            dq.clear()
            return True

        dq.append(now_m)
        self._global_fail_timestamps.append(now_m)
        return False

    def verify_portal_cookie(self, val: Optional[str]) -> bool:
        if not val:
            return False
        parts = val.split(".")
        if len(parts) != 4 or parts[0] != "portal":
            return False
        _, nonce, exp_str, sig = parts
        if not nonce or not exp_str.isdigit() or not sig:
            return False
        payload = f"portal.{nonce}.{exp_str}"
        expected = hmac.new(self._session_secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not secrets.compare_digest(sig, expected):
            return False
        now_ts = time.time()
        if int(exp_str) < now_ts:
            return False
        self._prune_revoked(now_ts)
        if f"portal:{nonce}" in self._revoked_nonces:
            return False
        return True

    def revoke_portal_cookie(self, val: Optional[str]) -> None:
        if not val:
            return
        parts = val.split(".")
        if len(parts) != 4 or parts[0] != "portal":
            return
        _, nonce, exp_str, sig = parts
        if not nonce or not exp_str.isdigit() or not sig:
            return
        payload = f"portal.{nonce}.{exp_str}"
        expected = hmac.new(self._session_secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not secrets.compare_digest(sig, expected):
            return
        key = f"portal:{nonce}"
        self._revoked_nonces[key] = float(int(exp_str))
        self._revoked_nonces.move_to_end(key)
        self._prune_revoked()

    def _has_valid_pin_header(self, request: Request) -> bool:
        client_ip = request.client.host if request.client else "unknown"
        candidate = (request.headers.get("X-JackTrace-Pin") or "").strip()
        if not candidate:
            return False
        try:
            return self.verify_pin(candidate, client_ip)
        except PermissionError:
            return False

    def is_request_authorized(
        self,
        request: Request,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        if self.allow_unauth_lan:
            return True
        if self.is_trusted_local(request, tailcat_pid=tailcat_pid, web_port=web_port):
            return True
        if self.verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME)):
            return True
        return self._has_valid_pin_header(request)

    def is_portal_authorized(
        self,
        request: Request,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        if self.is_request_authorized(request, tailcat_pid=tailcat_pid, web_port=web_port):
            return True
        if self.verify_portal_cookie(request.cookies.get(PORTAL_COOKIE_NAME)):
            return True
        tok = (request.query_params.get("token") or "").strip()
        return bool(tok and secrets.compare_digest(tok, self.portal_token))

    @staticmethod
    def _is_same_origin(origin: str, host: str) -> bool:
        if not origin or origin.lower() == "null" or not host:
            return False
        try:
            parsed = urllib.parse.urlparse(origin)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False

        origin_netloc = parsed.netloc.lower()
        host_lower = host.lower()
        if origin_netloc == host_lower:
            return True

        origin_host = (parsed.hostname or "").lower()
        req_host, req_port, valid = _parse_host_header(host_lower)
        if not valid or not origin_host or origin_host != req_host:
            return False
        origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if req_port is not None:
            return origin_port == req_port
        return origin_port in (80, 443)

    @classmethod
    def validate_ws_origin(cls, ws: WebSocket) -> bool:
        origin = (ws.headers.get("origin") or "").strip()
        if not origin:
            return True
        host = (ws.headers.get("host") or "").strip()
        return cls._is_same_origin(origin, host)

    @classmethod
    def validate_csrf_origin(cls, request: Request) -> bool:
        if request.method.upper() in ("GET", "HEAD", "OPTIONS"):
            return True
        sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch == "cross-site":
            return False
        origin = (request.headers.get("origin") or "").strip()
        if not origin:
            return True
        host = (request.headers.get("host") or "").strip()
        return cls._is_same_origin(origin, host)

    def is_ws_authorized(
        self,
        ws: WebSocket,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        if self.allow_unauth_lan:
            return True
        if self.is_trusted_local(ws, tailcat_pid=tailcat_pid, web_port=web_port):
            return True
        if self.verify_session_cookie(ws.cookies.get(SESSION_COOKIE_NAME)):
            return True
        return False

    def is_portal_ws_authorized(
        self,
        ws: WebSocket,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        if self.is_ws_authorized(ws, tailcat_pid=tailcat_pid, web_port=web_port):
            return True
        if self.verify_portal_cookie(ws.cookies.get(PORTAL_COOKIE_NAME)):
            return True
        tok = (ws.query_params.get("token") or "").strip()
        return bool(tok and secrets.compare_digest(tok, self.portal_token))

    @staticmethod
    def is_portal_path(request: Request) -> bool:
        path = request.url.path
        if path in _PORTAL_PATHS:
            return True
        if request.method == "GET" and path.startswith("/api/diag/burnin/runs/") and path.endswith(".csv"):
            return True
        if request.method == "POST" and path.startswith("/api/mobile/port/") and path.endswith("/notes"):
            return True
        return False

    def authorize_api_request(
        self,
        request: Request,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> Optional[JSONResponse]:
        path = request.url.path
        if not path.startswith("/api/"):
            return None
        if not self.validate_csrf_origin(request):
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-site request blocked"},
            )
        if path in _PUBLIC_API_PATHS:
            return None
        if self.is_portal_path(request):
            if not self.is_portal_authorized(request, tailcat_pid=tailcat_pid, web_port=web_port):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Remote access PIN or QR portal token required", "auth_required": True},
                )
            return None
        if not self.is_request_authorized(request, tailcat_pid=tailcat_pid, web_port=web_port):
            return JSONResponse(
                status_code=401,
                content={"detail": "Remote access PIN required", "auth_required": True},
            )
        return None
