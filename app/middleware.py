import asyncio
import hmac
import ipaddress
import logging
import re
import time
from collections import defaultdict
from urllib.parse import urlparse

from fastapi import HTTPException, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import settings

logger = logging.getLogger(__name__)

# Regex to validate CSP source values: scheme://host[:port] only
_CSP_ORIGIN_RE = re.compile(r"^https?://[a-zA-Z0-9\-._~:]+$")

# ASCII control characters (C0 and DEL), as uvicorn decodes them from %00..%1F
# and %7F. No qbitread URL contains one.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _route_path(scope: Scope) -> str:
    """The path routing matches on: scope["path"] minus any server root_path.

    uvicorn prepends its root_path (``--root-path`` / ``UVICORN_ROOT_PATH``) to
    scope["path"] while routing strips it again, so matching the raw path would
    let every request skip CSRF and the login limit once a root_path is set.
    Mirrors starlette's get_route_path(). Still the raw ASGI path, never
    request.url.path, which a crafted Host header can poison
    (GHSA-86qp-5c8j-p5mr / CVE-2026-48710).
    """
    path: str = scope["path"]
    root_path: str = scope.get("root_path", "")
    if root_path and path.startswith(root_path):
        if path == root_path:
            return ""
        if path[len(root_path)] == "/":
            return path[len(root_path):]
    return path


def _sanitize_csp_origin(value: str) -> str | None:
    """Validate that a value is safe for inclusion in a CSP directive.

    Returns the origin (scheme://host[:port]) if valid, None otherwise.
    This prevents CSP injection via crafted QBIT_BROWSER_HOST values.
    """
    value = value.strip()
    if not value:
        return None
    try:
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https"):
            return None
        if not parsed.hostname:
            return None
        origin = f"{parsed.scheme}://{parsed.hostname}"
        if parsed.port:
            origin += f":{parsed.port}"
        if _CSP_ORIGIN_RE.match(origin):
            return origin
    except Exception:
        pass
    logger.warning("QBIT_BROWSER_HOST value rejected for CSP: %r", value)
    return None


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "0"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if settings.SECURE_COOKIES:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        # API responses are per-user (an admin's /api/torrents carries ratios,
        # /api/auth/users the account list). Keep them out of shared caches,
        # such as a CDN "cache everything" rule in front of the app.
        if _route_path(request.scope).startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        # NOTE: 'unsafe-inline' is required for style-src because templates and JS
        # use inline style attributes extensively. Removing it requires migrating
        # all inline styles to CSS classes — tracked as a future improvement.
        # NOTE: script-src 'self' intentionally blocks proxy-injected inline scripts
        # (e.g. Cloudflare Rocket Loader). Templates use data-cfasync="false" and
        # DOMContentLoaded in JS to stay resilient when behind such proxies.
        csp = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "object-src 'none'"
        )
        browser_origin = _sanitize_csp_origin(settings.QBIT_BROWSER_HOST)
        if browser_origin:
            csp += f"; form-action 'self' {browser_origin}"
            csp += f"; frame-src 'self' {browser_origin}"
        else:
            csp += "; form-action 'self'"
        response.headers["Content-Security-Policy"] = csp
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding window rate limiter for the login endpoint."""

    def __init__(self, app, path: str = "/api/auth/login", limit: int | None = None, window: int = 60):
        super().__init__(app)
        self.path = path
        self.limit = limit if limit is not None else settings.LOGIN_RATE_LIMIT
        self.window = window
        self._hits: dict[str, list[float]] = defaultdict(list)
        self._lock = asyncio.Lock()

    def _get_client_ip(self, request: Request) -> str:
        # Join every X-Forwarded-For line, in order (RFC 9110 5.3): a proxy
        # that adds its own line (HAProxy's `option forwardfor`) puts it after
        # the client's, and headers.get() would return only the client's line.
        forwarded = ",".join(request.headers.getlist("x-forwarded-for"))
        client_ip = request.client.host if request.client else "unknown"
        if forwarded and self._is_trusted_proxy(client_ip):
            # Proxies append, so only the right-most entries are trustworthy:
            # walk back past our own proxies and stop at the first hop they
            # did not add. The left-most entry is whatever the client sent.
            for hop in reversed(forwarded.split(",")):
                hop = hop.strip()
                try:
                    ipaddress.ip_address(hop)
                except ValueError:
                    break
                client_ip = hop
                if not self._is_trusted_proxy(hop):
                    break
        return self._bucket(client_ip)

    @staticmethod
    def _bucket(ip: str) -> str:
        """Rate-limit key: the IPv4 address, or the /64 for IPv6 (one host
        typically controls a whole /64)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        if addr.version == 6:
            if addr.ipv4_mapped:
                return str(addr.ipv4_mapped)
            return str(ipaddress.ip_network(f"{addr}/64", strict=False))
        return str(addr)

    # Validated and normalised to networks by Settings at startup.
    _TRUSTED_NETWORKS = tuple(ipaddress.ip_network(p) for p in settings.TRUSTED_PROXIES)

    @classmethod
    def _is_trusted_proxy(cls, ip: str) -> bool:
        if not cls._TRUSTED_NETWORKS:
            return False  # Do not trust X-Forwarded-For unless proxies are explicitly configured
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped  # as _bucket() does
        return any(addr in net for net in cls._TRUSTED_NETWORKS)

    _MAX_TRACKED = 10_000

    def _clean(self, ip: str, now: float):
        cutoff = now - self.window
        hits = [t for t in self._hits.get(ip, ()) if t > cutoff]
        if hits:
            self._hits[ip] = hits
        else:
            self._hits.pop(ip, None)
        if len(self._hits) > self._MAX_TRACKED:
            for key in [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]:
                del self._hits[key]

    async def dispatch(self, request: Request, call_next):
        # Match on the ASGI scope path (see _route_path), not request.url.path:
        # a crafted Host header can poison request.url.path and let an attacker
        # slip past the login rate limiter.
        path = _route_path(request.scope)
        # starlette before 1.11.1 anchored route patterns with "$", which also
        # matches before a trailing "\n": POST /api/auth/login%0A ran the login
        # route but missed the exact match below, so it was never limited
        # (GHSA-r9ph-x68w-rx5r / CVE-2026-155940). Refuse every control
        # character before routing, whatever starlette version is installed.
        if _CONTROL_CHAR_RE.search(path):
            return Response(
                content='{"detail":"Not Found"}',
                status_code=404,
                media_type="application/json",
            )
        if path == self.path and request.method == "POST":
            ip = self._get_client_ip(request)
            now = time.time()

            async with self._lock:
                self._clean(ip, now)
                if len(self._hits[ip]) >= self.limit:
                    return Response(
                        content='{"detail":"Too many login attempts. Try again later."}',
                        status_code=429,
                        media_type="application/json",
                    )
                self._hits[ip].append(now)

        return await call_next(request)


class BodySizeLimitMiddleware:
    """Reject request bodies larger than max_bytes with 413 before they are
    buffered. The API only accepts small JSON documents."""

    def __init__(self, app: ASGIApp, max_bytes: int = 64 * 1024):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        for name, value in scope["headers"]:
            if name == b"content-length":
                if not value.isdigit() or int(value) > self.max_bytes:
                    return await self._reject(send)

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    # Chunked bodies have no Content-Length; FastAPI turns this
                    # into the 413 response while reading the body.
                    raise HTTPException(status_code=413, detail="Request body too large")
            return message

        await self.app(scope, limited_receive, send)

    @staticmethod
    async def _reject(send: Send):
        body = b'{"detail":"Request body too large"}'
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})


class CSRFMiddleware(BaseHTTPMiddleware):
    """Double-submit cookie CSRF protection for mutating requests."""

    SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
    EXEMPT_PATHS = {"/api/auth/login", "/api/auth/logout", "/api/auth/setup"}

    async def dispatch(self, request: Request, call_next):
        if request.method in self.SAFE_METHODS:
            return await call_next(request)

        # Match on the ASGI scope path (see _route_path), not request.url.path:
        # a crafted Host header can poison request.url.path and slip a mutating
        # /api/ request past CSRF validation.
        path = _route_path(request.scope)
        if path in self.EXEMPT_PATHS:
            return await call_next(request)

        # Only enforce CSRF on authenticated API endpoints
        if not path.startswith("/api/"):
            return await call_next(request)

        cookie_token = request.cookies.get("csrf_token")
        header_token = request.headers.get("x-csrf-token")

        # Compare as bytes: compare_digest raises TypeError on non-ASCII str,
        # which turned a malformed header into an unhandled 500.
        if not cookie_token or not header_token or not hmac.compare_digest(
            cookie_token.encode(), header_token.encode()
        ):
            return Response(
                content='{"detail":"CSRF validation failed"}',
                status_code=403,
                media_type="application/json",
            )

        return await call_next(request)
