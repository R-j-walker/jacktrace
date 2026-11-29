import hashlib
import hmac
import os
import secrets
import time
import urllib.parse
from collections import defaultdict, deque
from typing import Deque, Dict, Optional

from fastapi import Request, WebSocket

LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})
SESSION_COOKIE_NAME = "jt_session"
_MAX_FAILS_PER_MIN = 10
_FAIL_WINDOW_SEC = 60.0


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

    def _prune_failures(self, client_ip: str, now_m: float) -> Deque[float]:
        dq = self._fail_timestamps[client_ip]
        cutoff = now_m - _FAIL_WINDOW_SEC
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
        hdr_pin = (request.headers.get("X-JackTrace-Pin") or "").strip()
        if hdr_pin and secrets.compare_digest(hdr_pin, self.pin):
            return True
        qry_pin = (request.query_params.get("pin") or "").strip()
        if qry_pin and secrets.compare_digest(qry_pin, self.pin):
            return True
        return False

    def is_request_authorized(self, request: Request) -> bool:
        if self.allow_unauth_lan:
            return True
        client_host = request.client.host if request.client else None
        if self.is_local_host(client_host):
            return True
        if self.verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME)):
            return True
        return self._has_valid_pin_header_or_query(request)

    def is_portal_authorized(self, request: Request) -> bool:
        if self.is_request_authorized(request):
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

    def is_ws_authorized(self, ws: WebSocket) -> bool:
        if self.allow_unauth_lan:
            return True
        client_host = ws.client.host if ws.client else None
        if self.is_local_host(client_host):
            return True
        if self.verify_session_cookie(ws.cookies.get(SESSION_COOKIE_NAME)):
            return True
        qry_pin = (ws.query_params.get("pin") or "").strip()
        return bool(qry_pin and secrets.compare_digest(qry_pin, self.pin))
