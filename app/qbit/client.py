import asyncio
import logging
import re
import time

import httpx

logger = logging.getLogger(__name__)

# scheme://userinfo@ — the authority ends at the first / ? #, and the userinfo
# at its last @ (as httpx parses it). Not urlsplit(): it raises on a "[" or "]"
# in the password, which httpx accepts.
_USERINFO_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)[^/?#]*@")


def _redact_userinfo(url: str) -> str:
    """`url` with any user:password@ part masked, for logging. httpx sends a
    QBIT_HOST userinfo as Basic auth (e.g. to a proxy in front of qBit), so
    it is a credential and must not reach the log."""
    return _USERINFO_RE.sub(r"\1***@", url, count=1)


class QBitClient:
    def __init__(self, host: str, username: str, password: str):
        # Surrounding whitespace (a common .env slip) would hide the scheme
        # from _redact_userinfo.
        self._host = host.strip().rstrip("/")
        self._username = username
        self._password = password
        try:
            url = httpx.URL(self._host)
        except httpx.InvalidURL:
            # httpx quotes the part it could not parse, which for an unencoded
            # / ? # in the password is the start of the password.
            url = None
        # Only an absolute http(s) URL with a host can reach qBit, and only
        # that form has a userinfo display_host can find and mask. httpx
        # accepts "user:pw@qbit:8080" (scheme "user") and "http:user:pw@qbit"
        # (no host) without error, and the startup line logged them verbatim.
        # An "@" that httpx did not read as the end of a userinfo is a password
        # whose unencoded / ? # (after an empty or numeric "port") pushed it
        # into the path, query or fragment: "http://bob:/pw@qbit" parses as
        # host "bob". display_host cannot mask that either.
        # Fail without the value, and without chaining the original error.
        if (
            url is None
            or url.scheme not in ("http", "https")
            or not url.host
            or ("@" in self._host and not url.userinfo)
        ):
            raise ValueError(
                "QBIT_HOST must be an http:// or https:// URL with a host, e.g. "
                "http://qbit:8080 (value not shown: it may contain a password). "
                "Percent-encode any / ? # @ in a user:password@ part."
            )
        self.display_host = _redact_userinfo(self._host)
        self._client = httpx.AsyncClient(base_url=url, timeout=10.0)
        self._authenticated = False
        self._login_cooldown = 0
        self._last_login_failure = 0.0
        self._MAX_COOLDOWN = 300
        self._BAN_MAX_DURATION = 900  # 15 minutes total ban window
        self._BAN_PROBE_INTERVAL = 60  # retry every 60s during ban
        self._ban_detected_at = 0.0  # when ban was first detected
        self._login_lock = asyncio.Lock()
        # Read coalescing: concurrent callers for the same path share one
        # upstream fetch, and its result is reused for _CACHE_TTL seconds
        # (below the 2s minimum refresh rate, so the dashboard never sees
        # stale data). Without it, N parallel /api/torrents requests from a
        # logged-in user meant N full torrent lists held in memory at once.
        self._CACHE_TTL = 1.0
        self._cache: dict[str, tuple[float, dict | list]] = {}
        self._inflight: dict[str, asyncio.Task] = {}

    async def _login(self):
        async with self._login_lock:
            if self._authenticated:
                return  # Another coroutine already logged in while we waited
            await self._do_login()

    async def _do_login(self):
        # Circuit breaker: skip login if in cooldown
        now = time.monotonic()
        elapsed = now - self._last_login_failure

        # If banned and total ban window has elapsed, clear cooldown and retry
        if self._ban_detected_at > 0:
            ban_elapsed = now - self._ban_detected_at
            if ban_elapsed >= self._BAN_MAX_DURATION:
                logger.info(
                    "Ban window (%ds) expired. Retrying login.",
                    self._BAN_MAX_DURATION,
                )
                self._login_cooldown = 0
                self._ban_detected_at = 0.0

        if self._login_cooldown > 0 and elapsed < self._login_cooldown:
            remaining = int(self._login_cooldown - elapsed)
            raise ConnectionError(
                f"Login on cooldown ({remaining}s remaining). "
                f"Not contacting qBittorrent to avoid IP ban."
            )

        try:
            resp = await self._client.post(
                "/api/v2/auth/login",
                data={"username": self._username, "password": self._password},
            )
        except Exception as exc:
            self._record_login_failure()
            raise ConnectionError(f"qBittorrent unreachable: {exc}") from exc

        if resp.status_code == 200 and resp.text.strip() == "Ok.":
            self._authenticated = True
            self._login_cooldown = 0
            self._ban_detected_at = 0.0
            logger.info("Authenticated with qBittorrent")
        else:
            self._authenticated = False
            # Detect IP ban (403 with "banned" in response text)
            if resp.status_code == 403 and "banned" in resp.text.lower():
                self._record_login_failure(ban=True)
                raise ConnectionError(
                    f"IP banned by qBittorrent. Will probe every 60s until ban lifts."
                )
            self._record_login_failure()
            raise ConnectionError(f"qBittorrent login failed: {resp.text}")

    def _record_login_failure(self, ban: bool = False):
        self._last_login_failure = time.monotonic()
        if ban:
            if self._ban_detected_at == 0.0:
                self._ban_detected_at = time.monotonic()
            self._login_cooldown = self._BAN_PROBE_INTERVAL
            ban_elapsed = int(time.monotonic() - self._ban_detected_at)
            logger.warning(
                "IP banned by qBittorrent. Next probe in %ds (ban detected %ds ago).",
                self._login_cooldown,
                ban_elapsed,
            )
        else:
            self._ban_detected_at = 0.0
            if self._login_cooldown == 0:
                self._login_cooldown = 10
            else:
                self._login_cooldown = min(
                    self._login_cooldown * 2, self._MAX_COOLDOWN
                )
            logger.warning(
                "Login failed. Next attempt in %ds.", self._login_cooldown
            )

    async def _request(self, path: str, params: dict | None = None) -> dict | list:
        if not self._authenticated:
            await self._login()

        resp = await self._client.get(path, params=params)

        # Handle 403: distinguish IP ban from session expiry
        if resp.status_code == 403:
            if "banned" in resp.text.lower():
                self._record_login_failure(ban=True)
                raise ConnectionError(
                    "IP banned by qBittorrent. Will probe every 60s until ban lifts."
                )
            self._authenticated = False
            await self._login()
            resp = await self._client.get(path, params=params)

        # Not raise_for_status(): its message embeds the full request URL,
        # QBIT_HOST userinfo included, and callers log it.
        if not resp.is_success:
            raise ConnectionError(f"qBittorrent returned HTTP {resp.status_code} for {path}")
        content_type = resp.headers.get("content-type", "")
        if "application/json" not in content_type:
            raise ConnectionError(
                f"Unexpected Content-Type from qBittorrent: {content_type}"
            )
        return resp.json()

    def get_status(self) -> dict:
        now = time.monotonic()
        cooldown_remaining = 0
        if self._login_cooldown > 0 and self._last_login_failure > 0:
            elapsed = now - self._last_login_failure
            cooldown_remaining = max(0, int(self._login_cooldown - elapsed))

        ban_seconds_remaining = 0
        if self._ban_detected_at > 0:
            ban_elapsed = now - self._ban_detected_at
            ban_seconds_remaining = max(0, int(self._BAN_MAX_DURATION - ban_elapsed))

        return {
            "authenticated": self._authenticated,
            "ban_detected": self._ban_detected_at > 0,
            "cooldown_remaining": cooldown_remaining,
            "ban_seconds_remaining": ban_seconds_remaining,
        }

    def reset_circuit_breaker(self):
        self._login_cooldown = 0
        self._ban_detected_at = 0.0
        self._last_login_failure = 0.0
        self._authenticated = False
        logger.info("Circuit breaker reset by admin")

    async def force_login(self):
        self.reset_circuit_breaker()
        await self._login()

    async def _shared_get(self, path: str) -> dict | list:
        """GET `path` via _request(), sharing one in-flight fetch between
        concurrent callers and reusing a fresh result for _CACHE_TTL seconds.
        Errors are not cached. Callers must not mutate the returned data."""
        hit = self._cache.get(path)
        if hit is not None and time.monotonic() - hit[0] < self._CACHE_TTL:
            return hit[1]
        task = self._inflight.get(path)
        if task is None:
            task = asyncio.create_task(self._fetch_and_cache(path))
            self._inflight[path] = task
            task.add_done_callback(lambda t, p=path: self._fetch_done(p, t))
        # shield: one caller disconnecting must not cancel the fetch the
        # other callers are waiting on.
        return await asyncio.shield(task)

    async def _fetch_and_cache(self, path: str) -> dict | list:
        data = await self._request(path)
        entry = (time.monotonic(), data)
        self._cache[path] = entry
        # Drop the entry once it is stale, so an idle dashboard does not keep
        # the last torrent list in memory.
        asyncio.get_running_loop().call_later(self._CACHE_TTL, self._expire, path, entry)
        return data

    def _expire(self, path: str, entry: tuple[float, dict | list]) -> None:
        if self._cache.get(path) is entry:
            del self._cache[path]

    def _fetch_done(self, path: str, task: asyncio.Task) -> None:
        if self._inflight.get(path) is task:
            del self._inflight[path]
        if not task.cancelled():
            task.exception()  # mark retrieved even if every waiter went away

    async def get_torrents(self) -> list[dict]:
        return await self._shared_get("/api/v2/torrents/info")

    async def get_transfer_info(self) -> dict:
        return await self._shared_get("/api/v2/transfer/info")

    async def close(self):
        for task in list(self._inflight.values()):
            task.cancel()
        self._cache.clear()
        await self._client.aclose()
