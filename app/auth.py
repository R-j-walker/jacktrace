import hashlib
import hmac
import os
import secrets
import time
import urllib.parse
from collections import defaultdict, deque
from typing import Deque, Dict, Optional

from fastapi import Request, WebSocket
from fastapi.responses import JSONResponse

LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})
SESSION_COOKIE_NAME = "jt_session"
_MAX_FAILS_PER_MIN = 10
_FAIL_WINDOW_SEC = 60.0
_MAX_TRACKED_IPS = 256

_PORTAL_PATHS = frozenset(
    {
        "/api/audit/report.pdf",
        "/api/audit/report.csv",
        "/api/audit/report.json",
        "/api/audit/latest.pcap",
        "/api/diag/burnin/export.csv",
        "/api/mobile/summary",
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
    }
)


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
                    local_addr, rem_addr, state = cols[1].upper(), cols[2].upper(), cols[3]
                    if state == "01" and local_addr.endswith(cli_hex) and rem_addr.endswith(web_hex):
                        inode = cols[9]
                        if inode and inode != "0":
                            inodes.add(f"socket:[{inode}]")
        except OSError:
            continue
    if not inodes:
        return False
    fd_dir = f"/proc/{tailcat_pid}/fd"
    try:
        for fd_name in os.listdir(fd_dir):
            try:
                if os.readlink(os.path.join(fd_dir, fd_name)) in inodes:
                    return True
            except OSError:
                continue
    except OSError:
        return False
    return False


class LanAuthManager:
    """Protects LAN-exposed JackTrace routes with a per-boot PIN, signed session cookie, and QR portal token."""

    def __init__(self) -> None:
        env_pin = (os.getenv("NETTESTER_ACCESS_PIN") or "").strip()
        self.pin: str = env_pin if env_pin else f"{secrets.randbelow(1_000_000):06d}"
        self.portal_token: str = secrets.token_urlsafe(18)
        self._session_secret: bytes = secrets.token_bytes(32)
        self.allow_unauth_lan: bool = (
            os.getenv("NETTESTER_ALLOW_UNAUTH_LAN", "").strip().lower() in ("1", "true", "yes")
        )
        self._fail_timestamps: Dict[str, Deque[float]] = defaultdict(deque)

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
        """Detect reverse-proxied or tunnel-forwarded loopback traffic (such as Tailcat serve)."""
        headers = getattr(request_or_ws, "headers", None)
        if headers:
            if headers.get("x-forwarded-for") or headers.get("forwarded"):
                return True
            host_hdr = (headers.get("host") or "").strip()
            if host_hdr:
                if host_hdr.startswith("["):
                    if "]:" in host_hdr:
                        port_str = host_hdr.rsplit("]:", 1)[1]
                        if port_str.isdigit() and int(port_str) != int(web_port):
                            return True
                elif ":" in host_hdr:
                    port_str = host_hdr.rsplit(":", 1)[1]
                    if port_str.isdigit() and int(port_str) != int(web_port):
                        return True
        client = getattr(request_or_ws, "client", None)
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
        if len(self._fail_timestamps) > _MAX_TRACKED_IPS:
            stale_keys = []
            for key, hist in self._fail_timestamps.items():
                while hist and hist[0] < cutoff:
                    hist.popleft()
                if not hist and key != client_ip:
                    stale_keys.append(key)
            for key in stale_keys:
                self._fail_timestamps.pop(key, None)
        dq = self._fail_timestamps[client_ip]
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def verify_pin(self, pin: str, client_ip: str = "") -> bool:
        ip_key = (client_ip or "unknown").strip()
        now_m = time.monotonic()
        dq = self._prune_failures(ip_key, now_m)
        if len(dq) >= _MAX_FAILS_PER_MIN:
            raise PermissionError("Too many PIN attempts — wait 60 seconds and retry")

        candidate = (pin or "").strip()
        if candidate and secrets.compare_digest(candidate, self.pin):
            dq.clear()
            return True

        dq.append(now_m)
        return False

    def issue_session_cookie(self) -> str:
        nonce = secrets.token_hex(12)
        sig = hmac.new(self._session_secret, nonce.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{nonce}.{sig}"

    def verify_session_cookie(self, val: Optional[str]) -> bool:
        if not val or "." not in val:
            return False
        nonce, sig = val.split(".", 1)
        if not nonce or not sig:
            return False
        expected = hmac.new(self._session_secret, nonce.encode("ascii"), hashlib.sha256).hexdigest()
        return secrets.compare_digest(sig, expected)

    def _has_valid_pin_header_or_query(self, request: Request) -> bool:
        client_ip = request.client.host if request.client else "unknown"
        candidate = (request.headers.get("X-JackTrace-Pin") or "").strip() or (
            request.query_params.get("pin") or ""
        ).strip()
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
        return self._has_valid_pin_header_or_query(request)

    def is_portal_authorized(
        self,
        request: Request,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        if self.is_request_authorized(request, tailcat_pid=tailcat_pid, web_port=web_port):
            return True
        tok = (request.query_params.get("token") or "").strip()
        return bool(tok and secrets.compare_digest(tok, self.portal_token))

    @staticmethod
    def validate_ws_origin(ws: WebSocket) -> bool:
        origin = (ws.headers.get("origin") or "").strip()
        if not origin:
            return True
        host = (ws.headers.get("host") or "").strip()
        if not host:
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
        req_host = host_lower.split(":", 1)[0] if not host_lower.startswith("[") else host_lower
        if origin_host and req_host and origin_host == req_host:
            origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if ":" in host_lower and not host_lower.startswith("["):
                try:
                    req_port = int(host_lower.rsplit(":", 1)[1])
                    return origin_port == req_port
                except ValueError:
                    return False
            return origin_port in (80, 443)
        return False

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
        qry_pin = (ws.query_params.get("pin") or "").strip()
        if not qry_pin:
            return False
        client_host = ws.client.host if ws.client else "unknown"
        try:
            return self.verify_pin(qry_pin, client_host or "unknown")
        except PermissionError:
            return False

    def is_portal_ws_authorized(
        self,
        ws: WebSocket,
        tailcat_pid: Optional[int] = None,
        web_port: int = 8080,
    ) -> bool:
        if self.is_ws_authorized(ws, tailcat_pid=tailcat_pid, web_port=web_port):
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
        if not path.startswith("/api/") or path in _PUBLIC_API_PATHS:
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
