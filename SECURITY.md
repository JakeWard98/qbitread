# Security Policy

## Supported Versions

qBitRead is a rolling-release project. Security fixes land on `main` and are
published in the next tagged release. Only the latest release receives
security updates.

| Version        | Supported          |
|----------------|--------------------|
| Latest release | :white_check_mark: |
| Older releases | :x:                |

## Reporting a Vulnerability

Please **do not** report security issues in public GitHub issues.

Use GitHub's private vulnerability reporting:
1. Go to the [Security tab](https://github.com/JakeWard98/qbitread/security) on the repository.
2. Click **Report a vulnerability**.
3. Provide reproduction steps, affected versions, and impact.

You should receive an acknowledgement within 7 days. A fix or mitigation
timeline will follow once the report is triaged.

## Threat Model

qBitRead is designed to be a locked-down, read-only monitoring dashboard for a
single qBittorrent instance behind a trusted reverse proxy.

### What qBitRead defends against

- **Credential exposure to end users.** By default, qBittorrent credentials
  stay on the server — the browser never sees them. The one exception is the
  opt-in `ENABLE_BROWSER_AUTH` feature (default off); when enabled, the admin
  panel exposes the creds to the admin browser for IP-ban recovery.
- **Credentials in the log.** A `user:password@` in `QBIT_HOST` (sent as
  HTTP Basic auth) is masked in the startup line. Upstream errors are
  logged without the URL, and httpx's per-request log lines are off. A
  malformed `QBIT_HOST`, or one without `http://` or `https://`, stops
  startup with an error that does not repeat it.
- **Session hijacking.** JWTs live in `HttpOnly; SameSite=Strict` cookies. The
  `Secure` flag is applied when `SECURE_COOKIES=true` (i.e. behind HTTPS).
- **CSRF.** Double-submit cookie pattern on every mutating endpoint
  (`/api/auth/login`, `/api/auth/logout`, and `/api/auth/setup` are exempt by
  design; `setup` self-disables once any user exists).
- **Password brute force.** Login is rate-limited to `LOGIN_RATE_LIMIT`
  attempts per minute per IP (sliding window). Bcrypt hashing with a pinned
  cost factor of 12 protects against offline cracking if the DB leaks.
  A request path with a control character (such as `%0A`) is refused with
  404 before routing, so a spelling like `/api/auth/login%0A` can never reach
  the login route without being counted (images built before the 2026-12-28
  audit, v1.7.7 included, ship starlette 1.10.0, whose router accepted it).
- **User enumeration.** Login response timing is constant whether the username
  exists or not (bcrypt verification always runs against a dummy hash).
- **SQL injection.** All SQL is parameterised via `aiosqlite`.
- **SQLite full-text-search (FTS5) bugs.** SQLite's FTS5 extension has had
  several memory-safety bugs that can run code (CVSS up to 8.5), some with
  no fixed Debian package yet. They need a full-text table, which qBitRead
  never creates. Every database connection refuses to create one, attach
  another database file or rewrite the schema. It also refuses to open a
  database that already contains one, as such a file has been tampered
  with.
- **XSS in the dashboard.** All user-controlled strings are rendered via
  `textContent` or an `escHtml()` helper that is safe in both text and
  quoted-attribute contexts; CSP is `script-src 'self'` with
  `base-uri 'none'`, `object-src 'none'` and `form-action 'self'`.
- **Clickjacking.** `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'`.
- **Shared caches.** Every API response is sent with `Cache-Control: no-store`.
  A CDN or proxy in front of qBitRead (even one with a "cache everything"
  rule) therefore never stores one user's torrent list or the account list
  and serves it to someone else.
- **Reverse-proxy header spoofing.** `X-Forwarded-For` is only trusted when
  the request comes from an IP listed in `TRUSTED_PROXIES`, and then only
  the right-most hop your proxies did not add is used, so a client-supplied
  header cannot pick its own rate-limit bucket. All `X-Forwarded-For` lines
  are read, so this also holds behind a proxy that adds its own header line
  (HAProxy's `option forwardfor`) instead of extending the client's.
- **Stolen or stale sessions.** Logging out revokes that session's token on
  the server, so a copied cookie stops working immediately rather than at
  expiry. Changing a user's password revokes all of
  that user's existing sessions, and deleting a user permanently invalidates
  their tokens (re-creating the same username does not revive them).
- **Oversized requests.** Request bodies over 64 KiB are rejected with 413
  before they are buffered.
- **Request amplification against qBittorrent.** Concurrent dashboard
  requests share one upstream fetch and one rendered response, cached for
  1 second and then dropped. A logged-in user opening many parallel
  requests cannot multiply load on qBit.
- **Slow-reading clients pinning memory.** `/api/torrents` streams its
  body in 64 KiB chunks under uvicorn's write flow control, and lets one
  account have at most 4 multi-chunk sends in progress (more get 429). A
  send still unfinished after 60 seconds is abandoned and its body
  released, but it keeps its slot until the client disconnects, even if
  the request carried a body the server never read. A client
  that stops reading therefore pins at most 4 of the account's rendered
  bodies, for at most a minute, and at most 4 stuck connections, each
  holding a few hundred KiB of already-queued chunks until the client goes
  away. uvicorn has no write timeout, so a reverse proxy that buffers
  responses (nginx's default `proxy_buffering on`) is the full mitigation.
- **Resurrected bootstrap admin.** `ADMIN_PASSWORD` only creates the admin
  on an empty install. An admin account another admin deleted stays
  deleted across restarts.
- **Privilege escalation inside the container.** The app runs as non-root,
  and the image has no setuid/setgid binaries, so bugs that need one
  (glibc's setuid-environment flaws, for example) have nothing to target.

### What qBitRead does **not** defend against

- **A compromised qBittorrent instance.** If your qBit itself is malicious,
  qBitRead will faithfully display whatever it reports.
- **An unclaimed setup wizard.** Until the first admin account exists,
  `/api/auth/setup` is open to whoever reaches it first. qBitRead does not
  check the `Host` header, so on a LAN-only instance a malicious website can
  reach it through a visitor's browser (DNS rebinding). Set `ADMIN_PASSWORD`,
  or finish setup, before exposing the port.
- **Container escape or host compromise.** qBitRead runs as non-root inside
  the container, but that only mitigates — not eliminates — container escape
  risks. Keep the host patched.
- **Operators who expose port 8000 directly.** Always front qBitRead with an
  HTTPS reverse proxy and set `SECURE_COOKIES=true`.
- **Stolen data volumes.** The SQLite DB is not encrypted at rest. Password
  hashes are bcrypt'd, but usernames and roles are readable if someone can
  read the volume. Protect the volume at the OS level.
- **Weak operator passwords.** The setup wizard enforces the password policy;
  `ADMIN_PASSWORD` bootstrapping only logs a warning if weak. Use strong
  passwords.
- **Denial of service via upstream.** qBitRead does its own circuit-breaking
  against qBit, but a DoS-capable attacker on the qBit side can still exhaust
  the connection.

## Operational recommendations

- Run behind an HTTPS reverse proxy (Caddy, Nginx, Traefik) and set
  `SECURE_COOKIES=true`.
- Leave `ENABLE_BROWSER_AUTH` at its default `false` unless you actively need
  IP-ban recovery from your browser's IP.
- Configure `TRUSTED_PROXIES` so rate limiting counts the real client IP.
  If you run uvicorn yourself rather than the image, keep
  `--no-proxy-headers` on its command line. Otherwise uvicorn trusts
  `X-Forwarded-For` from loopback on its own.
- Back up the `/app/data` volume (contains `qbitread.db` and `.secret_key`)
  before upgrades.
- Update to new releases. Each release build applies the Debian security
  updates available that day (OpenSSL and glibc included), and fails rather
  than ship without them, so an older image keeps whatever OS packages were
  current when it was built.
- Keep `no-new-privileges` and `cap_drop: [ALL]` from the shipped compose
  files. The image already has no setuid/setgid binaries, but those options
  also cover anything mounted into the container.
- Rotate operator passwords periodically via the admin panel.
