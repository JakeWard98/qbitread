# CLAUDE.md

## Project Overview

qBitRead is a lightweight, read-only Docker web application that monitors a qBittorrent instance. It provides a dark, minimal dashboard showing all torrents with live speeds, progress, ETA, and ratios. The app is **read-only by design** — it only monitors torrents; it never modifies, adds, or deletes them.

### Why This App Exists

Self-hosted qBittorrent users need a simple, secure way to glance at torrent status without exposing the full qBittorrent Web UI. qBitRead provides a locked-down, multi-user dashboard that proxies all communication through a backend, keeping qBittorrent credentials completely hidden from the browser.

## Documentation Maintenance

At the start or end of every task/chat in this repo, scan all Markdown files
(`CLAUDE.md`, `README.md`, and any other `*.md` files in the project) and update
any whose content is rendered inaccurate or incomplete by the changes made in
that session. If nothing needs updating, no action is required — but the review
itself is mandatory.

## Tech Stack

- **Backend**: Python 3.12, FastAPI, Uvicorn (ASGI)
- **Frontend**: Vanilla JavaScript, HTML5, CSS3 (no frameworks)
- **Database**: SQLite via aiosqlite (raw async queries, no ORM)
- **HTTP Client**: httpx (async) for qBittorrent API calls
- **Auth**: JWT (PyJWT) + bcrypt password hashing
- **Container**: Docker (multi-stage build, non-root user)
- **CI/CD**: GitHub Actions -> GitHub Container Registry (GHCR)

## Project Structure

```
app/                    # Backend (FastAPI)
  main.py               # App entry point, lifespan, page routes
  config.py             # Pydantic Settings (env var config)
  database.py           # Hardened aiosqlite connection, DB init, migrations
  middleware.py          # Security headers, CSRF, rate limiting
  auth/                 # Authentication module
    models.py           # User dataclass model
    security.py         # JWT creation/verification, password hashing
    router.py           # Auth API endpoints
    schemas.py          # Pydantic request/response models
    dependencies.py     # FastAPI dependencies (get_current_user, require_admin)
  qbit/                 # qBittorrent integration
    client.py           # QBitClient with circuit breaker pattern
    router.py           # /api/torrents, /api/transfer endpoints
    schemas.py          # Torrent/transfer Pydantic schemas
templates/              # HTML pages (index, login, setup, admin)
static/
  js/                   # Vanilla JS (app.js, auth.js, setup.js, admin.js)
  css/style.css         # Dark theme with CSS variables
Dockerfile              # Multi-stage build
docker-compose.yml      # Production compose
.env.example            # Environment variable template
requirements.txt        # Python dependencies (pinned)
```

## Build & Run

```bash
# Development (no Docker)
pip install -r requirements.txt
export QBIT_HOST=http://localhost:8080 QBIT_PASSWORD=changeme ADMIN_PASSWORD='Dev-Passw0rd!' SECURE_COOKIES=false DATABASE_PATH=./data/qbitread.db
uvicorn app.main:app --reload --port 8000 --no-proxy-headers

# Production (Docker)
cp .env.example .env    # Edit with your qBittorrent details
docker compose up -d    # Access at http://localhost:8112
```

## Architecture & Design Preferences

### Backend-as-Proxy

The backend is the **only** component that talks to qBittorrent. The browser never communicates with qBittorrent directly. All qBit API calls go through FastAPI endpoints that require authentication. This is the most critical architectural decision in the app.

```
Browser  -->  FastAPI (auth + proxy)  -->  qBittorrent API
              credentials here only
```

### Design Principles

- **Read-only**: The app monitors torrents. It does not add, pause, resume, or delete them. Do not add write operations to the qBittorrent API surface.
- **Vanilla JS frontend**: No React, Vue, or other frameworks. Keep it simple — plain JavaScript with fetch() calls. No build step for frontend assets.
- **Async everywhere**: All backend I/O is async (httpx, aiosqlite). Do not introduce synchronous blocking calls.
- **Dark minimal UI**: The interface uses CSS variables for theming. The design is intentionally sparse — no unnecessary visual complexity.
- **Single-page feel**: Each page (dashboard, login, setup, admin) is a separate HTML template served by FastAPI, with JS handling dynamic behavior. Not a true SPA — no client-side routing.
- **Pydantic for all validation**: Request/response schemas use Pydantic models. Config uses pydantic-settings.
- **Circuit breaker on qBit client**: The `QBitClient` (`app/qbit/client.py`) uses exponential backoff (10s to 300s) on failed logins and detects IP bans (login probed every 60s for up to 15 minutes). Respect this pattern when modifying the client. Reads go through `_shared_get()`: concurrent callers share one in-flight upstream fetch, and the result is reused for 1 second (below the 2-second minimum refresh rate). `/api/torrents` also reuses one rendered body per ratio visibility (`_render_torrents()` in `app/qbit/router.py`). Both caches drop their entries after that second, so an idle app holds no torrent list. Callers must not mutate the shared data. `/api/torrents` sends its body through `_SharedBodyResponse`: 64 KiB chunks (so uvicorn's flow control applies), a 60-second send deadline, and at most 4 multi-chunk sends in progress per account (429 beyond that). The slot counter is keyed by `(user.id, user.created_at)`, not the id alone: `users.id` has no `AUTOINCREMENT`, so SQLite hands a deleted account's id to the next account created, and the deleted account's held slots would pass to it. At the deadline the body is released at once, but the send keeps its slot until the client disconnects: the `BaseHTTPMiddleware` layers above stay blocked on uvicorn's send until then, so freeing the slot early lets one account pile up stuck connections. Only `http.disconnect` ends that wait: an exception from `receive()` (such as the 413 `BodySizeLimitMiddleware` raises for an unread chunked body over 64 KiB) is swallowed rather than allowed to free the slot. Do not go back to a single-piece `Response` there: a non-reading client would pin the whole body.

## Security Requirements

**These are non-negotiable. Every change must preserve these guarantees.**

### Credential Isolation

- qBittorrent credentials (`QBIT_HOST`, `QBIT_USERNAME`, `QBIT_PASSWORD`) exist **only** on the backend. They must **never** appear in API responses, HTML templates, JavaScript, or any data sent to the browser.
- The sole documented exception is the opt-in `ENABLE_BROWSER_AUTH=true` feature: when explicitly enabled by the operator, `/api/qbit/browser-auth-creds` returns qBit credentials to an admin browser so the admin can POST a login to qBit from their own IP (used for IP-ban recovery). The endpoint returns 404 when the flag is false and the admin UI hides the form. Any future change here must keep this flag-gated invariant.
- qBit credentials are never logged either. `QBIT_HOST` may carry a `user:password@` (httpx sends it as Basic auth), so log `QBitClient.display_host`, never `settings.QBIT_HOST`. Never log an httpx request URL or a `raise_for_status()` message (both embed that userinfo); the `httpx` logger is held at WARNING in `app/main.py` for the same reason. `QBitClient` accepts only an absolute `http://` / `https://` URL with a host (surrounding whitespace stripped), the one form `display_host` can mask. Anything else stops startup with a generic error that names no value: a `QBIT_HOST` httpx rejects (`InvalidURL`, whose message quotes the unparsable part, e.g. a password prefix), the forms httpx accepts without a usable scheme or host (`user:pw@qbit:8080` parses as scheme `user`), and an `@` httpx did not parse as the end of a userinfo (`http://user:/pw@qbit` parses as host `user` with the password in the path).
- The `SECRET_KEY` is auto-generated and persisted to `/app/data/.secret_key` with `0o600` permissions. It must never be logged or exposed. If the key cannot be persisted (e.g. volume permission error) the app fails fast on startup rather than silently using an ephemeral key that would invalidate every existing JWT.

### Authentication & Session Security

- JWT tokens are stored in **HTTP-only, SameSite=Strict** cookies. Never move tokens to localStorage, sessionStorage, or response bodies.
- When `SECURE_COOKIES=true`, cookies get the Secure flag (required behind HTTPS reverse proxy).
- JWT expiry is 12 hours by default (`JWT_EXPIRY_MINUTES=720`). `verify_jwt()` requires the `exp` claim, so a token without one is rejected rather than never expiring.
- `JWT_ALGORITHM` is limited to `HS256` / `HS384` / `HS512` (a `Literal` in `app/config.py`, so anything else stops startup). `SECRET_KEY` is a shared secret; never allow an asymmetric algorithm or `none`.
- Each user has a random `token_version` that is embedded in their JWT (`ver`) and checked on every request. It is regenerated on password change, revoking existing sessions, and is unique per account, so a re-created username never revives an old token.
- Every JWT carries a random `jti`. Logout records it in the `revoked_tokens` table (rows are purged once the token would have expired), so a copied cookie stops working at logout while the account's other sessions stay signed in. Tokens without a `jti` are rejected. Both the API dependency and the page routes validate through `user_from_token()` in `app/auth/dependencies.py`; do not add a second validation path.
- bcrypt runs in a worker thread (`run_in_threadpool`), never on the event loop (the startup bootstrap included). Passwords are capped at 72 bytes (bcrypt's limit).
- Passwords are hashed with **bcrypt** (with salt). Never store or compare plaintext passwords.

### CSRF Protection

- Double-submit cookie pattern: CSRF token in cookie + `X-CSRF-Token` header on mutating requests.
- Exempt paths: `/api/auth/login`, `/api/auth/logout`, `/api/auth/setup` only.
- CSRF and the login rate limiter match on `_route_path(scope)` in `app/middleware.py`: the raw ASGI path minus any server `root_path`, which is the path routing matches on. Never match on `request.url.path` (a crafted `Host` header can poison it) or on the bare `scope["path"]` (uvicorn prepends `--root-path` / `UVICORN_ROOT_PATH` to it).
- Do not add CSRF exemptions without careful consideration.

### Rate Limiting

- Login endpoint is rate-limited to 5 attempts per minute per IP (sliding window).
- `RateLimitMiddleware` answers 404 to any `_route_path` holding an ASCII control character (`\x00`-`\x1f`, `\x7f`), before routing. starlette before 1.11.1 anchored route patterns with `$`, which also matches before a trailing `\n`, so `POST /api/auth/login%0A` ran the login route but missed the limiter's exact path match (GHSA-r9ph-x68w-rx5r / CVE-2026-155940). Keep the check even with the `starlette>=1.11.2` floor: it holds whatever starlette a stale build resolves. Any new exact-path security check belongs after it.
- Honours `X-Forwarded-For` only when the direct peer is in `TRUSTED_PROXIES`, and then uses the right-most hop not in `TRUSTED_PROXIES` (never the client-supplied left-most entry). Every `X-Forwarded-For` header line is joined, in order, before that walk: a proxy that adds its own line (HAProxy's `option forwardfor`) puts it after the client's. IPv6 clients are bucketed per /64.
- `TRUSTED_PROXIES` entries are validated and normalised to networks at startup. A malformed entry (or a host name) stops the app with a config error, instead of silently disabling the entries after it.
- uvicorn runs with `--no-proxy-headers` (Dockerfile CMD and the dev command). Without it, uvicorn rewrites the client address from `X-Forwarded-For` for any loopback peer, before this check runs.

### Security Headers

Applied via `SecurityHeadersMiddleware` in `app/middleware.py`:
- `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'` — when `QBIT_BROWSER_HOST` is set and passes origin validation, `form-action` becomes `'self' <browser-origin>` and `frame-src 'self' <browser-origin>` is added.
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `X-XSS-Protection: 0` (modern browsers; disables the legacy auditor)
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Strict-Transport-Security: max-age=63072000; includeSubDomains` — only set when `SECURE_COOKIES=true` (HSTS over HTTP would cause upgrade loops).
- `Cache-Control: no-store` on every `/api/` response (matched on `_route_path`), unless the route set its own. API bodies are per-user, so they must stay out of shared caches such as a CDN "cache everything" rule. Pages are static files and keep no `Cache-Control`; static assets get `no-cache, must-revalidate`.

### SQLite Hardening

- Every connection is opened through `_connect()` in `app/database.py`, which builds a `_HardenedConnection` (passed to `aiosqlite.connect` as `factory`). Do not call `aiosqlite.connect` anywhere else.
- `_HardenedConnection` turns on `SQLITE_DBCONFIG_DEFENSIVE` (no `writable_schema`, and no writes to `sqlite_dbpage` or shadow tables), turns off `SQLITE_DBCONFIG_TRUSTED_SCHEMA`, and installs an authorizer that denies `CREATE VIRTUAL TABLE`, `DROP` of a virtual table, `ATTACH` and `DETACH`. It refuses to open a database whose `PRAGMA table_list` shows a virtual table: the app never creates one, so the file has been tampered with. Startup then fails, and requests get a 500. That pragma runs under `_pragma_only`, an authorizer that denies everything but the pragma: unguarded, `table_list` connects each virtual table to count its columns, which runs FTS5 code on the planted file before the refusal.
- Why: the image's Debian `libsqlite3` is built with FTS5, which keeps getting code-execution CVEs (CVE-2026-119373, -119374, -154739, -154740, -159452; CVSS 4.0 8.5) with no fixed package yet. All of them need a virtual table. The fixed library ships with the release build's `apt-get upgrade` once Debian publishes it. Keep this hardening anyway: qbitread needs no virtual tables.
- `Connection.setconfig()` needs Python 3.12 or newer.

### Same-Origin Only

- No CORS headers are set. The app only accepts same-origin requests. Do not add CORS middleware unless explicitly required.

### Docker Security

- Container runs as non-root `appuser` (no login shell). Application code is root-owned; only `/app/data` is writable by `appuser`.
- The shipped compose files run the container with a read-only root filesystem (`tmpfs` for `/tmp`), `cap_drop: [ALL]` and `no-new-privileges`.
- Multi-stage build minimizes attack surface.
- The runtime stage (`AS runtime`) runs `apt-get upgrade`, so a build ships the Debian security fixes available that day even when the floating `python:3.12-slim` tag is behind. Its `apt-get update` uses `--error-on=any`: a plain `update` exits 0 when an index cannot be fetched, which would make `upgrade` a silent no-op, so the build fails instead. The release workflow sets `no-cache-filters: runtime` so the registry cache never replays an old upgrade layer. Keep all three when editing the Dockerfile or workflow.
- The runtime image has no setuid/setgid binaries: a step after `upgrade` strips every bit and fails the build if one remains. This keeps glibc's setuid-environment (`AT_SECURE`) bugs unreachable even when the container runs without `no-new-privileges`. Any new `apt-get` step in the runtime stage goes before it.
- SQLite database and secret key persisted in `/app/data/` volume. The data dir is created `0700`, a new DB `0600`, and `.secret_key` is kept at `0600` (tightened at startup if looser).
- `ADMIN_PASSWORD` bootstraps the admin only while the `users` table is empty. Once any account exists, a deleted `ADMIN_USERNAME` is not re-created.
- Settings use `hide_input_in_errors=True`, so a config validation error never echoes env values (passwords, `SECRET_KEY`) into the log.

## Code Style & Patterns

- **No test framework** currently in the project.
- **Middleware order matters**: SecurityHeaders -> RateLimiting -> CSRF -> BodySizeLimit (applied in reverse in `main.py`). BodySizeLimit (64 KiB, 413) must stay innermost.
- **Error handling**: qBit client returns structured error responses; frontend shows connection status indicator with error messages.
- **Frontend polling**: Dashboard polls `/api/torrents` and `/api/transfer` at a configurable interval (default 5 seconds, stored in `app_settings` DB table, adjustable via admin panel). On errors, it backs off exponentially up to 60 seconds.
- **Dependencies are pinned** in `requirements.txt`. Direct deps use `==` (starlette uses a `>=` security floor). Security-relevant transitive deps (`h11`, `anyio`, `idna`, `certifi`, `pydantic`, `python-dotenv`) carry `>=` floors, each with a comment naming the advisory it closes. Update versions deliberately.

## Environment Variables

All configuration is via environment variables. See `.env.example` for the full list with defaults. Key variables:

| Variable | Required | Description |
|----------|----------|-------------|
| `QBIT_PASSWORD` | Yes | qBittorrent password (server-side only) |
| `QBIT_HOST` | Yes | qBittorrent Web UI URL (no default; e.g. `http://qbit:8080`) |
| `SECRET_KEY` | No | JWT signing key (auto-generated if not set) |
| `ADMIN_PASSWORD` | Recommended | Bootstrap admin password (setup wizard if omitted) |
| `SECURE_COOKIES` | No | Set `true` behind HTTPS proxy |
| `REFRESH_RATE` | No | Initial dashboard polling interval in seconds (default: `5`, range: 2–300). Seeds `app_settings` on first run only; admin panel value takes precedence on subsequent starts |
| `TRUSTED_PROXIES` | No | Reverse proxy IPs/CIDRs whose `X-Forwarded-For` is trusted for rate limiting. Comma-separated or JSON array; empty = trust none. IP addresses and CIDRs only: a malformed entry or host name stops startup |
| `ENABLE_BROWSER_AUTH` | No | Opt-in admin feature (default: `false`). When true, `/api/qbit/browser-auth-creds` returns qBit credentials to the admin browser for IP-ban recovery. Off: endpoint returns 404 and the admin UI hides the form |

## CI/CD

GitHub Actions workflow (`.github/workflows/docker-release.yml`):
- Triggers on GitHub release publication
- Multi-platform builds: `linux/amd64`, `linux/arm64`
- Pushes to GitHub Container Registry (GHCR)
- Actions are pinned by commit SHA; the QEMU binfmt image (`setup-qemu-action` `image`) and the BuildKit image (`setup-buildx-action` `driver-opts`) are pinned by digest. Bump them deliberately
- Semantic version tags: `1.2.3`, `1.2`, `1`, `latest` (or `beta` for pre-releases)
- Registry layer cache in GHCR; the `runtime` stage is always rebuilt (`no-cache-filters`) so its `apt-get upgrade` stays current
