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

- **Backend**: Rust (edition 2024), axum on hyper/tokio
- **Frontend**: Vanilla JavaScript, HTML5, CSS3 (no frameworks), compiled into the binary
- **Database**: SQLite via rusqlite, built from source without virtual-table extensions (raw SQL, no ORM)
- **HTTP Client**: reqwest with rustls for qBittorrent API calls
- **Auth**: HMAC-signed JWT (`src/security.rs`, on aws-lc) + bcrypt password hashing
- **Container**: Docker (static binary on `scratch`, non-root user)
- **CI/CD**: GitHub Actions -> GitHub Container Registry (GHCR)

## Project Structure

```
src/                    # Backend
  main.rs               # Startup, shared state, `qbitread healthcheck`
  config.rs             # Env var config, .env file, SECRET_KEY file
  database.rs           # Hardened SQLite connection, schema, migrations, admin bootstrap
  security.rs           # JWT signing/verification, password hashing, random values
  auth.rs               # /api/auth/*, session validation, extractors (CurrentUser, Admin, Body)
  qbit.rs               # QBitClient (circuit breaker, shared reads), /api/torrents, /api/transfer, /api/qbit/*
  web.rs                # Router, request guard (rate limit, CSRF, body size, headers), large sends, pages, static files, connections
  log.rs                # info!/warning!/error! macros
tests/
  http.rs               # Black-box HTTP tests, run against a real server process
  common/mod.rs         # Test harness and fake qBittorrent
  image.sh              # Checks a built image under the compose file's restrictions
templates/              # HTML pages (index, login, setup, admin)
static/                 # js/ (app, auth, setup, admin), css/style.css, favicons
.cargo/config.toml      # SQLite compile flags (security relevant)
Cargo.toml, Cargo.lock  # Dependencies
Dockerfile              # Static binary on scratch
docker-compose.yml      # Production compose
.env.example            # Environment variable template
app/, requirements.txt  # The previous Python backend. Not built or shipped; kept as the reference for the tests until the Rust version has had a beta release, then to be deleted
```

A new file in `static/` or `templates/` must be added to `ASSETS` in `src/web.rs` (a unit test fails otherwise).

## Build, Run & Test

```bash
# Development (no Docker)
export QBIT_HOST=http://localhost:8080 QBIT_PASSWORD=changeme ADMIN_PASSWORD='Dev-Passw0rd!' SECURE_COOKIES=false DATABASE_PATH=./data/qbitread.db LISTEN_ADDR=127.0.0.1:8000
cargo run

# Before every commit
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test

# Production (Docker)
cp .env.example .env    # Edit with your qBittorrent details
docker compose up -d    # Access at http://localhost:8112
```

The tests in `tests/http.rs` see only HTTP, log output and the data directory, so they also run against the Python backend, and must pass on both while `app/` exists (see README, "Development").

## Architecture & Design Preferences

### Backend-as-Proxy

The backend is the **only** component that talks to qBittorrent. The browser never communicates with qBittorrent directly. All qBit API calls go through endpoints that require authentication. This is the most critical architectural decision in the app.

```
Browser  -->  qBitRead (auth + proxy)  -->  qBittorrent API
              credentials here only
```

### Design Principles

- **Read-only**: The app monitors torrents. It does not add, pause, resume, or delete them. Do not add write operations to the qBittorrent API surface.
- **Vanilla JS frontend**: No React, Vue, or other frameworks. Keep it simple — plain JavaScript with fetch() calls. No build step for frontend assets.
- **Never block the event loop**: network I/O is async; SQLite (`Db::run`) and bcrypt run on blocking threads.
- **Few dependencies**: the Rust rewrite exists to cut patching. Prefer a few lines of std over a new crate, and leave default features off.
- **No `unsafe`**: `unsafe_code = "forbid"` in `Cargo.toml`.
- **Dark minimal UI**: The interface uses CSS variables for theming. The design is intentionally sparse — no unnecessary visual complexity.
- **Single-page feel**: Each page (dashboard, login, setup, admin) is a separate HTML file served by the backend, with JS handling dynamic behavior. Not a true SPA — no client-side routing.
- **Validation**: request bodies are serde structs read through the `Body` extractor (put it last in a handler, so authentication comes first), plus explicit checks. Error text never repeats the input, which may be a password. Errors are always `{"detail": "<string>"}`; the frontend shows `detail` as is.
- **Circuit breaker on qBit client**: `QBitClient` (`src/qbit.rs`) uses exponential backoff (10s to 300s) on failed logins and detects IP bans (login probed every 60s for up to 15 minutes). Respect this pattern when modifying the client.
- **Shared reads**: `SharedRead` lets concurrent callers share one in-flight upstream fetch and reuses a good result for 1 second (below the 2-second minimum refresh rate). For `/api/torrents` it holds the two rendered bodies (with and without ratio). A timer drops them, so an idle app holds no torrent list.
- **Large sends**: `/api/torrents` bodies over 64 KiB go out in chunks through `Sends`, at most 4 at a time per account (429 beyond that). A send not finished after 60 seconds has its connection closed, which frees the body and the slot. Slots are keyed by `(user.id, user.created_at)`, not the id alone: `users.id` has no `AUTOINCREMENT`, so SQLite hands a deleted account's id to the next account created. `StallGuard` also closes any connection whose write makes no progress for 60 seconds. Do not send that body in one piece: a non-reading client would pin all of it.

## Security Requirements

**These are non-negotiable. Every change must preserve these guarantees.**

### Credential Isolation

- qBittorrent credentials (`QBIT_HOST`, `QBIT_USERNAME`, `QBIT_PASSWORD`) exist **only** on the backend. They must **never** appear in API responses, HTML templates, JavaScript, or any data sent to the browser.
- The sole documented exception is the opt-in `ENABLE_BROWSER_AUTH=true` feature: when explicitly enabled by the operator, `/api/qbit/browser-auth-creds` returns qBit credentials to an admin browser so the admin can POST a login to qBit from their own IP (used for IP-ban recovery). The endpoint returns 404 when the flag is false and the admin UI hides the form. Any future change here must keep this flag-gated invariant.
- qBit credentials are never logged either. `QBIT_HOST` may carry a `user:password@` (sent as Basic auth), so log `QBitClient::display_host`, never `config.qbit_host`. `parse_host()` splits the userinfo off, so the URLs the client requests never contain it, and `describe()` strips the URL from reqwest errors. Only an absolute `http://` / `https://` URL with a host is accepted (surrounding whitespace stripped). Anything else stops startup with a generic error that names no value, including an `@` the parser did not read as the end of a userinfo (`http://user:/pw@qbit` parses as host `user` with the password in the path). `Config` deliberately has no `Debug`.
- The `SECRET_KEY` is auto-generated and persisted to `/app/data/.secret_key` with `0o600` permissions. It must never be logged or exposed. If the key cannot be persisted (e.g. volume permission error) the app fails fast on startup rather than silently using an ephemeral key that would invalidate every existing JWT.

### Authentication & Session Security

- JWT tokens are stored in **HTTP-only, SameSite=Strict** cookies. Never move tokens to localStorage, sessionStorage, or response bodies.
- When `SECURE_COOKIES=true`, cookies get the Secure flag (required behind HTTPS reverse proxy).
- JWT expiry is 12 hours by default (`JWT_EXPIRY_MINUTES=720`). `Tokens::verify()` requires every claim, `exp` included, so a token without one is rejected rather than never expiring.
- `JWT_ALGORITHM` is limited to `HS256` / `HS384` / `HS512` (the `JwtAlgorithm` enum in `src/config.rs`; anything else stops startup). `SECRET_KEY` is a shared secret; never allow an asymmetric algorithm or `none`. The JWT code is written out on purpose: one HMAC, checked before anything is parsed, instead of a general JWT library with RSA/JWK/PEM code and its advisories.
- Each user has a random `token_version` that is embedded in their JWT (`ver`) and checked on every request. It is regenerated on password change, revoking existing sessions, and is unique per account, so a re-created username never revives an old token.
- Every JWT carries a random `jti`. Logout records it in the `revoked_tokens` table (rows are purged once the token would have expired), so a copied cookie stops working at logout while the account's other sessions stay signed in. Tokens without a `jti` are rejected. Both the API dependency and the page routes validate through `session_user()` in `src/auth.rs`; do not add a second validation path.
- bcrypt runs on a blocking thread, never on the event loop. Passwords are capped at 72 bytes (bcrypt's limit).
- Passwords are hashed with **bcrypt** (with salt). Never store or compare plaintext passwords.

### CSRF Protection

- Double-submit cookie pattern: CSRF token in cookie + `X-CSRF-Token` header on mutating requests.
- Exempt paths: `/api/auth/login`, `/api/auth/logout`, `/api/auth/setup` only.
- CSRF and the login rate limiter match on `req.uri().path()` in `guard()` (`src/web.rs`): the undecoded path, which is exactly what the router matches on. Never decode or normalise it for a check, or a differently spelled path could reach a handler without the check.
- Do not add CSRF exemptions without careful consideration.

### Rate Limiting

- Login endpoint is rate-limited to 5 attempts per minute per IP (sliding window).
- Honours `X-Forwarded-For` only when the direct peer is in `TRUSTED_PROXIES`, and then uses the right-most hop not in `TRUSTED_PROXIES` (never the client-supplied left-most entry). Every `X-Forwarded-For` header line is joined, in order, before that walk: a proxy that adds its own line (HAProxy's `option forwardfor`) puts it after the client's. IPv6 clients are bucketed per /64.
- `TRUSTED_PROXIES` entries are validated and normalised to networks at startup. A malformed entry (or a host name) stops the app with a config error, instead of silently disabling the entries after it.

### Security Headers

Applied by `guard()` in `src/web.rs`, to every response:
- `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'` — when `QBIT_BROWSER_HOST` is set and passes origin validation, `form-action` becomes `'self' <browser-origin>` and `frame-src 'self' <browser-origin>` is added.
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `X-XSS-Protection: 0` (modern browsers; disables the legacy auditor)
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Strict-Transport-Security: max-age=63072000; includeSubDomains` — only set when `SECURE_COOKIES=true` (HSTS over HTTP would cause upgrade loops).
- `Cache-Control: no-store` on every `/api/` response. API bodies are per-user, so they must stay out of shared caches such as a CDN "cache everything" rule. Pages have no `Cache-Control`; JS and CSS get `no-cache, must-revalidate`.

### SQLite Hardening

- SQLite is compiled from the source bundled with `libsqlite3-sys`. `.cargo/config.toml` turns off FTS3/4/5, R-Tree, dbstat and extension loading, which that crate enables by default. A unit test fails if those flags stop taking effect. FTS5 keeps getting code-execution CVEs, all of which need a virtual table.
- Every connection is opened through `connect()` in `src/database.rs`. Do not open one anywhere else. It turns on `SQLITE_DBCONFIG_DEFENSIVE` (no `writable_schema`, no writes to raw pages), turns off `SQLITE_DBCONFIG_TRUSTED_SCHEMA`, and installs an authorizer that denies `CREATE VIRTUAL TABLE`, `DROP` of a virtual table, `ATTACH` and `DETACH`. It refuses to open a database whose `PRAGMA table_list` shows a virtual table: the app never creates one, so the file has been tampered with. That pragma runs under an authorizer that denies everything else, because it would otherwise connect the virtual table.
- Keep this second layer even though FTS5 is compiled out: qbitread needs no virtual tables.

### Same-Origin Only

- No CORS headers are set. The app only accepts same-origin requests. Do not add CORS middleware unless explicitly required.

### Docker Security

- The image is `scratch` plus the static binary, the CA certificates and an empty data directory: no shell, package manager, system libraries or setuid programs. Do not add a base image or a `RUN` to the runtime stage.
- Runs as uid/gid 999, the ids the Python image used, so existing volumes stay readable. Do not change them. Only `/app/data` is writable.
- The shipped compose files run the container with a read-only root filesystem, `cap_drop: [ALL]` and `no-new-privileges`.
- Crates are pinned by `Cargo.lock` (`--locked`). The Rust image floats on `rust:1-alpine`, and releases build with `no-cache` and `pull`, so each one has the current toolchain, musl and CA certificates. Keep all of that.
- SQLite database and secret key persisted in `/app/data/` volume. The data dir is created `0700`, a new DB `0600`, and `.secret_key` is kept at `0600` (tightened at startup if looser).
- `ADMIN_PASSWORD` bootstraps the admin only while the `users` table is empty. Once any account exists, a deleted `ADMIN_USERNAME` is not re-created.
- A config error names the variable, never its value (it could be a misplaced password).

## Code Style & Patterns

- **Tests**: a behaviour change needs a test in `tests/http.rs`; pure logic gets a unit test beside it.
- **Check order matters**: rate limit -> CSRF -> body size (64 KiB, 413), in `check()` in `src/web.rs`. Headers go on every response, rejections included.
- **Error handling**: qBit client returns structured error responses; frontend shows connection status indicator with error messages.
- **Frontend polling**: Dashboard polls `/api/torrents` and `/api/transfer` at a configurable interval (default 5 seconds, stored in `app_settings` DB table, adjustable via admin panel). On errors, it backs off exponentially up to 60 seconds.
- **Dependencies are locked** in `Cargo.lock`. CI runs `cargo audit` on every pull request and weekly. Update with `cargo update` deliberately, and run the tests after.
- **No secrets in panics or errors**: do not derive `Debug` on anything holding credentials.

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
| `LISTEN_ADDR` | No | Address and port to listen on (default: `0.0.0.0:8000`) |
| `ENABLE_BROWSER_AUTH` | No | Opt-in admin feature (default: `false`). When true, `/api/qbit/browser-auth-creds` returns qBit credentials to the admin browser for IP-ban recovery. Off: endpoint returns 404 and the admin UI hides the form |

## CI/CD

`.github/workflows/ci.yml`: fmt, clippy, tests, an image build and check (amd64 and arm64) and `cargo audit` on pull requests, `main` and weekly.

`.github/workflows/docker-release.yml`:
- Triggers on GitHub release publication
- Multi-platform builds: `linux/amd64`, `linux/arm64`
- Pushes to GitHub Container Registry (GHCR)
- Each platform is built natively on its own runner (no QEMU), then joined into one tagged image
- Actions are pinned by commit SHA and the BuildKit image (`setup-buildx-action` `driver-opts`) by digest. Bump them deliberately
- Semantic version tags: `1.2.3`, `1.2`, `1`, `latest` (or `beta` for pre-releases)
- No layer cache (`no-cache`, `pull`), so every release has the current toolchain and CA certificates
