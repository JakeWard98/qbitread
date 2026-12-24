<div align="center">
  
[![CodeQL](https://img.shields.io/github/actions/workflow/status/JakeWard98/qbitread/github-code-scanning/codeql?label=CodeQL&logo=github&logoColor=white)](https://github.com/JakeWard98/qbitread/actions/workflows/github-code-scanning/codeql) ![GitHub Release](https://img.shields.io/github/v/release/JakeWard98/qBitRead?color=purple&label=Release&logo=github&logoColor=white) ![GitHub License](https://img.shields.io/github/license/JakeWard98/qBitRead?label=License) ![Image Size](https://img.shields.io/badge/Image%20Size-12MB-blue?logo=docker&logoColor=white) ![Tech Stack](https://img.shields.io/badge/Tech%20Stack-Rust%20%7C%20HTML%20%7C%20CSS%20%7C%20JavaScript-blue?color=orange&logo=rust&logoColor=white)

</div>

<div align="center">

# qBitRead <img src="static/favicon.svg" alt="qBitRead Logo" width="30">

</div>

A lightweight, read-only Docker web app for monitoring your qBittorrent instance. Dark, minimal dashboard with live speeds, progress, ETA, and multi-user authentication.

> **Disclaimer:** This is a personal project built for my own homelab, completely written with Claude AI. It is available for anyone to use, but **use at your own risk**. No warranties or guarantees are provided.

## Features

- **Real-time monitoring** — dashboard polls at a configurable interval (default 5 seconds, adjustable in the admin panel), backing off up to 60 seconds on repeated errors and resetting on reconnect. Values below 5s are not recommended — qBittorrent may rate-limit or block API calls if polled too aggressively
- **Filtering** — All, Downloading, Seeding, Completed, Running, Stopped, Active, Stalled (with live counts)
- **Sortable columns** — Name, Size, Progress, DL/UL Speed, ETA, Ratio, Status
- **Search** — instant case-insensitive filtering by torrent name
- **Multi-user auth** — JWT-based login with admin, monitor, and user roles
- **Admin panel** — create/delete users, change passwords, view qBittorrent connection status, configure dashboard refresh rate
- **Password policy** — 8+ characters, uppercase, lowercase, digit, special character required
- **Weak password detection** — grandfathered passwords flagged with a dashboard banner
- **Setup wizard** — guided first-run setup if no admin password is configured
- **Mobile responsive** — sort dropdown and flexible layouts for smaller screens
- **Read-only by design** — monitors torrents only; never modifies, adds, or deletes them
- **Credential isolation** — qBittorrent credentials never leave the server (unless an admin opts in to `ENABLE_BROWSER_AUTH`)

## Screenshots

### Desktop

**Sign in**

![Sign in page](docs/images/login.png)

**Dashboard**

![Dashboard view](docs/images/dashboard.png)

**Active torrents**

![Active torrents filter](docs/images/active.png)

**Admin panel**

![Admin panel](docs/images/admin.png)

## Architecture

```mermaid
flowchart TB
    UI["Browser (same-origin)<br/>Dashboard · Login · Admin · Setup"]
    MW["web.rs guard<br/>security headers · rate limit → CSRF → body size"]
    AuthR["auth.rs — /api/auth/* (JWT + bcrypt)"]
    QbitR["qbit.rs — /api/torrents · /api/transfer · /api/qbit/*"]
    Client["QBitClient — reqwest + circuit breaker"]
    DB[("qbitread.db<br/>/app/data")]
    Key[".secret_key"]
    Qbit[("qBittorrent Web API")]

    UI -- "JWT + CSRF" --> MW
    MW --> AuthR
    MW --> QbitR
    AuthR --> DB
    AuthR -. signs .-> Key
    QbitR --> Client
    Client -- "server-side creds" --> Qbit
```

The backend is the only component that communicates with qBittorrent. The browser never talks to qBittorrent directly — all requests are proxied through authenticated endpoints.

## Quick Start

```bash
# Clone and configure
git clone https://github.com/JakeWard98/qbitread.git
cd qbitread
cp .env.example .env
# Edit .env with your qBittorrent details

# Run with Docker
docker compose up -d

# Open http://localhost:8112
```

If you set `ADMIN_PASSWORD` in `.env`, the admin account is created automatically on a fresh install. Otherwise, a setup wizard guides you through it on first visit. `ADMIN_PASSWORD` only bootstraps an empty install: once any account exists, deleting the `ADMIN_USERNAME` account is permanent, and it is not re-created on restart.

> **Note:** until the first admin account exists, anyone who can reach qBitRead can complete the setup wizard and become admin. Set `ADMIN_PASSWORD`, or finish setup yourself, before the port is reachable by anyone else.

## Docker Image

Published to GitHub Container Registry with `linux/amd64` and `linux/arm64` support.

```bash
docker pull ghcr.io/jakeward98/qbitread:latest
```

The `/app/data` volume holds two files: `qbitread.db` (SQLite database with all users) and `.secret_key` (auto-generated JWT signing key). Back up this volume before upgrading or migrating.

### Upgrading from the Python version

The backend was rewritten in Rust. Your volume, accounts, passwords, settings and even open sessions carry over, and you can go back to the Python image on the same volume. In your compose file or Portainer stack:

1. **Change the health check.** The image no longer contains Python, so the old check would mark the container unhealthy. Use the line below, or delete the `healthcheck:` section, as the image has the same check built in:

   ```yaml
   healthcheck:
     test: ["CMD", "/qbitread", "healthcheck"]
   ```

2. Remove any `command:` or `entrypoint:` override that runs `uvicorn`. To listen on another address or port, set `LISTEN_ADDR` (default `0.0.0.0:8000`). uvicorn's `--root-path` has no equivalent.
3. There is no shell in the image, so `docker exec ... sh` does not work. Use `docker logs`.

If `QBIT_HOST` is `https://` with a certificate from your own CA, mount that CA's certificate and point `SSL_CERT_FILE` at it, as before. A self-signed certificate that is itself marked as a CA (what a plain `openssl req -x509` makes) is no longer accepted as the server's certificate: sign one with a CA, or use `http://` on the Docker network.

A few invalid settings now stop startup instead of being accepted: `JWT_EXPIRY_MINUTES` below 1, a negative `LOGIN_RATE_LIMIT` or `REFRESH_RATE`, and a `QBIT_HOST` with an unencoded `@` after the host.

### Tags

**Stable releases** (e.g. `v1.2.3`):

| Tag | Description |
|-----|-------------|
| `1.2.3` | Exact version — pinned, never changes |
| `1.2` | Latest patch in the `1.2.x` line |
| `1` | Latest minor + patch in the `1.x.x` line |
| `latest` | Most recent stable release |

**Pre-releases** (e.g. `v1.2.3-beta.1`):

| Tag | Description |
|-----|-------------|
| `1.2.3-beta.1` | Exact pre-release version |
| `beta` | Most recent pre-release |

Pre-releases do **not** update `latest`.

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `QBIT_HOST` | Yes | — | qBittorrent Web UI URL (e.g. `http://qbit:8080`). Must start with `http://` or `https://`, or the app will not start. A `user:password@` part is sent as HTTP Basic auth (e.g. for a proxy in front of qBit) and is masked in the log |
| `QBIT_USERNAME` | Yes | `admin` | qBittorrent username |
| `QBIT_PASSWORD` | Yes | — | qBittorrent password |
| `SECRET_KEY` | No | auto-generated | JWT signing key. Auto-generated and persisted to the data volume if not set |
| `ADMIN_USERNAME` | No | `admin` | Bootstrap admin username |
| `ADMIN_PASSWORD` | No | — | Bootstrap admin password, used only while no accounts exist. If omitted, a setup wizard runs on first visit |
| `SECURE_COOKIES` | No | `false` | Set to `true` behind an HTTPS reverse proxy |
| `QBIT_BROWSER_HOST` | No | — | Browser-accessible qBittorrent URL (used for the browser auth feature) |
| `JWT_EXPIRY_MINUTES` | No | `720` | Session token lifetime in minutes (default: 12 hours) |
| `JWT_ALGORITHM` | No | `HS256` | JWT signing algorithm: `HS256`, `HS384` or `HS512`. Any other value stops startup with a config error |
| `LOGIN_RATE_LIMIT` | No | `5` | Max login attempts per minute per IP |
| `TRUSTED_PROXIES` | No | — | Comma-separated list of trusted reverse proxy IPs or CIDRs (e.g. `10.0.0.1,172.18.0.0/16`; a JSON array also works). Ensures rate limiting counts the real client IP, not the proxy. Host names are not supported, and a malformed entry stops startup with a config error |
| `LISTEN_ADDR` | No | `0.0.0.0:8000` | Address and port to listen on inside the container. Rarely needed: change the published port instead |
| `REFRESH_RATE` | No | `5` | Dashboard polling interval in seconds on first run (range: 2–300). Once set, the admin panel value takes precedence — this env var only seeds the default for new deployments |
| `ENABLE_BROWSER_AUTH` | No | `false` | Opt-in admin feature that returns qBit credentials to the browser so an admin can trigger a login from their own IP (helps resolve qBit IP bans). When `false` (the default) `/api/qbit/browser-auth-creds` returns 404 and the form is hidden. Enabling this means the qBit credentials leave the server |

## User Roles

| Capability | User | Monitor | Admin |
|------------|:----:|:-------:|:-----:|
| View dashboard | Yes | Yes | Yes |
| View ratio column | No | Yes | Yes |
| Manage users | No | No | Yes |
| View qBit connection status | No | No | Yes |
| Retry qBit login | No | No | Yes |

The Monitor role exists to grant ratio visibility to trusted non-admin users without giving full admin access.

## Reverse Proxy (HTTPS)

Do not expose the app port directly (8112 on the host, 8000 in the container); when a proxy on the same host fronts it, bind it to `127.0.0.1:8112:8000`. Use a reverse proxy for TLS termination and set `SECURE_COOKIES=true`.

**Caddy** (recommended — automatic HTTPS):

```
qbit.yourdomain.com {
    reverse_proxy qbitread:8000
}
```

**Nginx:**

```nginx
server {
    listen 443 ssl;
    server_name qbit.yourdomain.com;

    ssl_certificate     /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location / {
        proxy_pass http://127.0.0.1:8112;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

If your reverse proxy runs on a different IP from the container, set `TRUSTED_PROXIES` to its IP so rate limiting uses the real client IP rather than the proxy IP. qBitRead then uses the right-most `X-Forwarded-For` entry your proxies did not add, so a client cannot dodge the limit by sending its own header. `X-Forwarded-For` is never trusted from any other peer, loopback included: if you run qBitRead without Docker behind a proxy on the same host, set `TRUSTED_PROXIES=127.0.0.1,::1`.

## Security

- **JWT cookies** — HTTP-only, SameSite=Strict, Secure flag when behind HTTPS
- **CSRF protection** — double-submit cookie pattern on all mutating requests
- **Rate limiting** — 5 login attempts per minute per IP
- **Password policy** — enforced on all new accounts; weak existing passwords are flagged
- **Security headers** — CSP, X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy, and `Cache-Control: no-store` on every API response so a CDN or shared cache never stores one user's data
- **Credential isolation** — by default, qBittorrent credentials exist only on the server and are never sent to the browser or written to the log. The opt-in `ENABLE_BROWSER_AUTH` feature is the one documented exception
- **Almost nothing in the image** — one static binary and the CA certificates. No shell, package manager, language runtime, system libraries or setuid programs
- **Non-root container** — runs as uid 999 and works with a read-only root filesystem and no capabilities
- **Memory-safe backend** — written in Rust with `unsafe` code forbidden in the project itself. SQLite and the cryptography library (aws-lc) are still C underneath
- **Locked-down SQLite** — compiled without full-text search (FTS5) and other virtual-table extensions. Connections also cannot create virtual tables, attach other database files or rewrite the schema, and a database file that already holds a virtual table is refused
- **Audited dependencies** — CI checks every locked dependency against the RustSec advisory database on each pull request and weekly
- **Auto-generated secrets** — `SECRET_KEY` created and persisted on first run if not provided

## Troubleshooting

**"Cannot connect to qBittorrent"**
Check that `QBIT_HOST` is reachable from the container. If using Docker, use the container/service name (e.g. `http://qbittorrent:8080`), not `localhost`.

**"IP Banned"**
qBittorrent bans IPs after too many failed login attempts. qBitRead detects this and stops normal login retries, probing once every 60 seconds for up to 15 minutes. Verify your `QBIT_USERNAME` and `QBIT_PASSWORD` are correct, then use the admin panel's "Retry Login" button. If the ban is tied to your container's IP rather than your browser's, open qBittorrent directly and log in there to clear it — or set `ENABLE_BROWSER_AUTH=true` to enable the in-app Browser Auth form (trade-off: credentials are sent to the admin browser).

**Dashboard not loading**
Check browser console for errors. Ensure your reverse proxy is forwarding headers correctly and that `SECURE_COOKIES` matches your setup (true for HTTPS, false for HTTP).

**CSP console warning: "blocked an inline script (script-src-elem)" behind Cloudflare**
qBitRead's `Content-Security-Policy` is intentionally strict (`script-src 'self'`) and blocks any inline `<script>` injected into the page by an upstream proxy. The warning is cosmetic — the dashboard does not need the injected script and continues to work. To silence it, disable Cloudflare's **Email Address Obfuscation** (Scrape Shield → Email Address Obfuscation) and **Rocket Loader** (Speed → Optimization → Content Optimization) for the qBitRead hostname.

**"Cannot reach qBittorrent: Cannot set properties of null" after upgrading**
This means your browser or CDN is still serving a cached, pre-upgrade `app.js`. qBitRead now ships `Cache-Control: no-cache, must-revalidate` on JS/CSS so future upgrades invalidate automatically, but a one-time cache purge may be needed after upgrading from an older version: hard-reload (`Ctrl+Shift+R`) and, if you sit behind Cloudflare, purge `/static/js/app.js` from the Cloudflare cache once.

## Development

Needs a current stable Rust and a C compiler. The pages in `templates/` and `static/` are compiled into the binary, so restart after changing them.

```bash
export QBIT_HOST=http://localhost:8080
export QBIT_PASSWORD=changeme
export ADMIN_PASSWORD='Dev-Passw0rd!'
export SECURE_COOKIES=false
export DATABASE_PATH=./data/qbitread.db   # default /app/data is for the container
export LISTEN_ADDR=127.0.0.1:8000
cargo run
```

```bash
cargo test                          # unit tests and black-box HTTP tests
docker build -t qbitread:test . && tests/image.sh qbitread:test
```

The HTTP tests start a real server against a fake qBittorrent. They were first written against the previous Python backend, which stays in `app/` until the Rust version has had a beta release. To run them against it, and to test moving a data directory between the two:

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
QBITREAD_TEST_CMD=".venv/bin/uvicorn app.main:app --port {port} --no-proxy-headers" cargo test --test http
```

## Tech Stack

- **Backend** — Rust, axum on hyper/tokio
- **Frontend** — Vanilla JavaScript, HTML5, CSS3 (no frameworks, no build step)
- **Database** — SQLite via rusqlite (raw SQL, no ORM)
- **HTTP Client** — reqwest with rustls
- **Auth** — HMAC-signed JWT + bcrypt
- **Container** — static binary on an empty (`scratch`) image
- **CI/CD** — GitHub Actions to GitHub Container Registry
