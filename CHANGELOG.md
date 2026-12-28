# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **2026-12-28 security audit — 1 Moderate fix (login rate-limit bypass via
  a trailing `%0A`), new starlette and python-dotenv floors, SQLite
  CVE-2026-159452 (CVSS 4.0 8.5) confirmed blocked, dependency and image scan,
  housekeeping.**
  Scheduled weekly audit. GitHub's Dependabot and code-scanning alert APIs
  still return 403 to the audit environment, secret scanning is still
  blocked, and the repository has no security advisories. CodeQL's last run
  (the 2026-12-26 scheduled run on `main`) passed. The manual check:
  - `pip-audit` on `requirements.txt` and on the resolved 21-package tree
    (Python 3.12): 0 findings.
  - The OSV PyPI database (snapshot of 2026-12-27), matched against every
    resolved version: no advisory, and none published or changed since the
    2026-12-21 audit.
  - **Repository advisories not yet in those feeds.** The release notes of
    every new upstream version were read. Two projects have published
    advisories on GitHub that pip-audit and OSV do not list yet:
    - starlette (2026-12-18/19): GHSA-r9ph-x68w-rx5r / CVE-2026-155940
      (Moderate, 4.8; fixed 1.11.1), which was reachable here (entry
      below). Also GHSA-g2cf-gvmv-xqv6 / CVE-2026-155725 (High, 7.5;
      multipart `charset=punycode` DoS; fixed 1.11.0), GHSA-c375-xmjr-3hg8
      / CVE-2026-156195 (Moderate, 5.9; backtracking on routes with several
      parameters in one segment; fixed 1.11.2) and GHSA-x93w-7jmp-whwp /
      CVE-2026-152758 (Low, 3.7; Windows-only StaticFiles ADS; fixed
      1.11.2). None of those three is reachable. No route parses a form,
      and a 30 KB multipart field name sent with `charset=punycode` got 422
      in 13 ms on starlette 1.10.0. Every route has at most one parameter
      per segment, and the image is Linux.
    - python-dotenv 1.2.5 (2026-12-26): GHSA-3f4c-pq79-c39p /
      CVE-2026-142609 (High, 7.3; affects 0.21.0–1.2.4). `dotenv list
      --format=shell|export` prints keys unquoted, so a crafted `.env` key
      runs shell commands when the output is `eval`'d. Not reachable:
      qbitread never runs the `dotenv` CLI. The image does ship it
      (`/venv/bin/dotenv`, and `click` is installed for uvicorn).
  - The Rust lockfiles of the compiled wheels (`bcrypt` 5.1.0,
    `pydantic-core` 2.50.5; 129 crates), matched against the OSV crates.io
    database: the same five advisories as last week (`serde_json` 1.0.151
    ×3, `url` 2.5.8, `ctutils` 0.4.2), none reachable. Nothing new, and
    neither package has a new release.
  - The base image's `dpkg` list, matched against the OSV Debian database
    (snapshot of 2026-12-28). The `python:3.12-slim` tag is unchanged
    (digest `sha256:df5f432e…`, built 2026-12-19, CPython 3.12.16, Debian
    13.8). No advisory has a fix newer than what is installed. Since
    2026-12-10, the only DSA for an installed package is DSA-6714-1
    (shadow), whose fixed version the tag already carries. New unfixed CVEs:
    - **SQLite: 28 CVEs published 2026-12-21..24** (CVE-2026-156327..156335,
      -159445..159460, -159502..159504). The highest is **CVE-2026-159452**
      (CVSS 4.0 8.5), a heap overflow in `fts5PoslistFilterCallback()` from
      a malformed FTS5 index. It needs an FTS5 table, which the #92
      hardening blocks. That hardening was re-tested against the image's
      `libsqlite3.so.0.8.6` (3.46.1-7+deb13u2):
      - it denies `CREATE VIRTUAL TABLE` with FTS5 (including in `temp`),
        FTS4 or R-Tree, `ATTACH`, `writable_schema` edits and `sqlite_dbpage`
        writes;
      - it refuses a planted FTS5 `users` table at open, with only
        `PRAGMA table_list` run.

      That also covers the other virtual-table bugs: FTS5 (-156330,
      -159458, -159504), FTS3/4 (-156333, -156334) and R-Tree (-156328).
      Most of the rest are in code Debian's library does not include:
      - `ext/misc` and shell code: `sha1`, `decimal`, `ieee754`, `regexp`,
        `zipfile`, `diskused`, `.recover`, `.expert`, `qrf`. Probed: each
        is "no such function/module".
      - Compile options Debian does not set: HIDDEN_COLUMNS,
        SORTER_REFERENCES, RBU, kvvfs.
      - The session C API, which Python never calls.

      The core-SQL ones are DoS crashes that need the attacker's own SQL or
      a planted database file. They are -156329 (`VACUUM`, which qbitread
      never runs), -159451 (chained generated columns), -159502 (chained
      views) and -159453 (multi-database commit, which needs `ATTACH`). A
      planted file means write access to the data volume, which already
      gives full control of the accounts. No change.
    - OpenSSL CVE-2026-120664 (CVSS 3.1 7.5, 2026-12-22): an invalid RFC
      3779 extension makes path validation slow, but only when the verify
      callback accepts errors. Python's `ssl`, which httpx uses, installs
      no such callback. Not reachable.
  - The OSV GitHub Actions database for the six workflow actions, and the
    OSV Go database for the pinned BuildKit v0.35.1: no advisory.
  - The image itself could not be built here: `deb.debian.org` is not
    reachable from the audit environment. The runtime stage's
    `apt-get update --error-on=any` stopped the build (exit 100) instead of
    shipping stale packages, as designed (#90).
  - A review of the backend's path matching and request parsing against the
    upstream changes above, then an end-to-end run on a live instance. The
    code is unchanged since the 2026-12-21 review.

  Nothing is Critical, High or Low.
  - **Moderate: `POST /api/auth/login%0A` bypassed the login rate limit
    (GHSA-r9ph-x68w-rx5r / CVE-2026-155940).**
    - starlette before 1.11.1 anchors its route patterns with `$`. In
      Python, `$` also matches before a trailing `\n`, and uvicorn decodes
      `%0A` into the path. So `/api/auth/login\n` ran the login route.
      `RateLimitMiddleware` limits only an exact `_route_path` match, so it
      never counted those requests. CSRF does not stop a script: it sets
      its own `csrf_token` cookie and a matching `X-CSRF-Token` header.
    - Reproduced on starlette 1.10.0 against a running instance. 8 wrong
      passwords in a row all got 401 (never 429), the right password
      returned an admin session, and the plain path still hit 429 after 5.
    - The resolved tree already has starlette 1.11.2 (404). But the floor
      was `>=1.3.1`, and every image built before 2026-12-18 has a starlette
      older than 1.11.1. That includes v1.7.7, built on 2026-11-30 when
      1.10.0 was the newest release. Online password guessing was limited
      only by bcrypt's speed.
    - The fix:
      - The starlette floor is now `>=1.11.2`, which closes all four
        starlette advisories.
      - `RateLimitMiddleware` answers 404 to any path with an ASCII control
        character, before routing. That holds whatever starlette a stale
        build resolves.
    - Tested on starlette 1.10.0 and 1.11.2:
      - `%0A`, `%0D`, `%00`, `%09`, `%7F`, `%0A%0A` and `x%0A` variants of
        the login path, and `/static/css/style.css%0A`, all get 404. The
        404 carries the security headers and `no-store`.
      - The plain login still gets 429 on the 6th attempt.
      - Login, `/me`, the page routes, static files, user create (403
        without CSRF), role change, delete, refresh-rate read/write and
        logout with revocation all still work.
  - **python-dotenv floor `>=1.2.5`** (GHSA-3f4c-pq79-c39p, above). It is
    a transitive dependency (pydantic-settings asks only for `>=1.2.2`).
    Without the floor, a stale resolve or the GHCR builder-stage cache could
    ship 1.2.4.
  - **Reviewed, no change:**
    - `fastapi` stays at 0.141.1. 0.168.4/0.168.5 (2026-12-21/25) fix
      router `repr()` and speed up routing. 0.169.0/0.169.1 (2026-12-27)
      add MCP support and validate single parameters in Pydantic string
      mode. No advisory, and they still require `opentelemetry-api`.
      0.141.1 accepts starlette 1.11.x (it asks for `>=0.46.0`).
    - `uvicorn` 0.55.0, `httpx` 0.28.1 and `PyJWT` 2.15.0 stay, as before.
      None has a new release or advisory.
    - The app's own regexes. pydantic's `pattern` (Rust `regex`) rejects
      `admin\n` as a username. `_CSP_ORIGIN_RE` and `_USERINFO_RE` only see
      operator config, after `urlsplit()` has removed newlines.
  - **Housekeeping:**
    - `.gitignore` and `.dockerignore` now ignore backup copies of the
      database (`*.db.bak`, `*.db.backup`, `*.db.old`, `*.sqlite.bak`,
      `*.sqlite3.bak`) and of the signing key (`.secret_key.*`). Those
      copies hold the same bcrypt hashes and JWT key, and none of the
      existing patterns matched them.
    - The `requirements.txt` notes cover the releases above.
    - CLAUDE.md, SECURITY.md and README document the control-character
      refusal. CLAUDE.md and `app/database.py` add CVE-2026-159452 to the
      FTS5 list.
  - **Release note:** the latest release is still v1.7.7 (2026-11-30). Its
    image predates #88, #90, #92 and this entry: it has OpenSSL 3.5.9, glibc
    2.41-12+deb13u5, no SQLite hardening and a starlette older than 1.11.1
    (the `%0A` bypass above). Publish a release to ship the fixes.
- **2026-12-21 security audit — 2 Info hardening fixes, dependency and image
  scan, housekeeping.**
  Scheduled weekly audit. GitHub's Dependabot and code-scanning alert APIs
  still return 403 to the audit environment, secret scanning is still
  blocked, and the repository has no security advisories. CodeQL's last
  runs (the 2026-12-19 scheduled run on `main`, #90 and #91) all passed.
  The manual check:
  - `pip-audit` on `requirements.txt` and on the resolved 21-package tree
    (Python 3.12): 0 findings.
  - The OSV PyPI database (snapshot of 2026-12-20), matched against every
    resolved version: no advisory. None of the 21 packages has had an
    advisory published or changed since the 2026-12-14 audit.
  - The Rust lockfiles of the compiled wheels (`bcrypt` 5.1.0,
    `pydantic-core` 2.50.5; 129 crates), matched against the OSV crates.io
    database: the same five advisories as last week (`serde_json` 1.0.151
    ×3, `url` 2.5.8, `ctutils` 0.4.2), none reachable (see 2026-12-14 and
    2026-12-07). Nothing new, and neither package has a new release.
  - The base image's `dpkg` list, matched against the OSV Debian database.
    The `python:3.12-slim` tag was rebuilt 2026-12-19 (CPython 3.12.16,
    Debian 13.8, 87 packages) and now carries glibc 2.41-12+deb13u6 and
    OpenSSL 3.5.10 itself. No advisory has a fix newer than what is
    installed. New unfixed CVEs:
    - SQLite FTS5, CVSS 8.5: mitigated in #92 (entry below).
    - `perl` File::Path / Module::Load (CVE-2026-139841/139842/139843/
      139845, CVE-2026-151128/151129, 2026-12-14): only `perl-base` is
      installed (dpkg's maintainer scripts use it at build time), and the
      app never runs Perl. No fix exists yet.
  - The OSV GitHub Actions database for the six workflow actions, and the
    OSV Go database for the pinned BuildKit v0.35.1: no advisory.
  - An independent code review of the backend, frontend, Dockerfile,
    compose files and workflow, run against live instances. These used a
    stub qBittorrent serving hostile torrent names, then 40k torrents for
    load. Nothing Critical, High, Moderate or Low. Two Info items were
    fixed:
  - **Info: authenticated API responses had no `Cache-Control`.**
    - Only `/api/qbit/browser-auth-creds` sent `no-store`. `/api/torrents`
      (an admin's carries ratios), `/api/transfer`, `/api/auth/me`,
      `/api/auth/users` and `/api/qbit/connection-info` sent no
      `Cache-Control` and no `Vary`.
    - With a CDN in front (the README already covers Cloudflare) and a
      "cache everything" rule, a shared cache could store one user's
      response and serve it to anyone. That needs an operator
      misconfiguration: CDNs don't cache JSON by default.
    - The fix: `SecurityHeadersMiddleware` adds `Cache-Control: no-store`
      to every `/api/` response (matched on `_route_path`) unless the route
      set its own.
    - Tested on a live instance: all five endpoints above, plus 401, 403
      (CSRF), a failed login and an unknown `/api/` path, now send
      `no-store`. Pages and static files are unchanged.
  - **Info: a JWT without `exp` was accepted and never expired.**
    - `verify_jwt()` checked `exp` only when it was present. `create_jwt()`
      always sets it, and forging a token needs `SECRET_KEY`, so this is
      hardening only.
    - The fix: `jwt.decode(..., options={"require": ["exp"]})`.
    - Tested: a token signed with the real key and carrying the right
      `ver` and `jti`, but no `exp`, now gets 401 from the API and a
      redirect from `/admin`. Normal sessions still work.
  - **Reviewed, clean:**
    - The login rate limiter, against encoded, case-varied, slash-varied
      and absolute-form paths, other methods, HTTP/1.0 and spoofed
      `X-Forwarded-For` / `X-Real-IP` / `Forwarded`. Every variant got 429
      or failed to route.
    - CSRF, including under `--root-path`. The pre-setup
      `/api/auth/setup` rejects `text/plain`, form and multipart bodies
      (422).
    - Roles (a `user` session got 403 on all 9 admin endpoints).
    - The JWT `alg`/key/`jti`/`ver` checks, logout revocation, and
      revocation on password change.
    - XSS: the real `render()` run in Node against hostile names,
      categories and states, and every `innerHTML` sink in `admin.js`.
    - Credential and log isolation. `magnet_uri` and tracker passkeys never
      reach the browser.
    - The 64 KiB body cap, and the `/api/torrents` send-slot cap with
      non-reading clients.
    - Headers and CSP on every status code, static-file traversal,
      parameterised SQL, and the Dockerfile, compose and workflow
      hardening.
  - **Housekeeping:** `.gitignore` and `.dockerignore` now also ignore the
    `*.sqlite-wal` / `*.sqlite-shm` / `*.sqlite3-wal` / `*.sqlite3-shm`
    sidecars. They hold database pages, and only the `.db` spellings were
    covered. The `requirements.txt` notes now cover the releases below.
  - **Reviewed, no change:**
    - `fastapi` stays at 0.141.1. 0.168.1..0.168.3 (2026-12-14..17) only
      fix the per-dependency concurrency limit added in 0.166..0.168. No
      security fix, and they still require `opentelemetry-api`.
    - `uvicorn` stays at 0.55.0. 0.57.0 (2026-12-14) adds a
      `--timeout-lame-duck` shutdown mode. 0.58.0 (2026-12-16) makes the
      `auto` loop and HTTP choice prefer the optional `zuvloop` / `zttp`
      packages, which are not installed. No advisory. The source diff was
      reviewed.
    - `httpx` 0.29.0 and `PyJWT` 2.15.1 stay untaken, as before.
  - **Release note:** the latest release, v1.7.7 (2026-11-30), predates
    #88, #90 and #92. Its image still ships OpenSSL 3.5.9 and glibc
    2.41-12+deb13u5 (DSA-6682-1, DSA-6693-1) and has no SQLite hardening.
    Publish a release to ship them.

- **2026-12-21 security audit — SQLite FTS5 code-execution CVEs (CVSS 4.0
  8.5, no fixed Debian package): database connections can no longer reach
  FTS5 code.**
  - The image's Python uses Debian's `libsqlite3-0` 3.46.1-7+deb13u2. It is
    built with `ENABLE_FTS5` (and FTS3/4, `DBPAGE_VTAB`, `SESSION`).
    Matching the `python:3.12-slim` `dpkg` list (CPython 3.12.16, Debian
    13.8, rebuilt 2026-12-19) against the OSV Debian database found no
    advisory with a fix newer than the installed version. It did find these
    unfixed FTS5 CVEs, which neither Debian nor a SQLite release has fixed
    yet:
    - **CVE-2026-154739** (8.5, published 2026-12-17): a NEAR query on an
      FTS5 table with `pgsz=65536` overflows a heap buffer in
      `fts5ExprNearIsMatch()`. Needs the ability to run SQL.
    - **CVE-2026-154740** (8.5, 2026-12-17): heap overflow in
      `fts5MergePrefixLists()` from a crafted FTS5 index, built by SQL or
      supplied as a database file.
    - **CVE-2026-119373** and **CVE-2026-119374** (8.5, 2026-10-30): heap
      overflows in `fts5MergeRowidLists()` and `fts5DoSecureDelete()`, the
      second from a crafted database file.
    - Lower-scored FTS5 bugs from the same batch: CVE-2026-152923 (4.8),
      CVE-2026-154741 (4.4), CVE-2026-154742 (4.8). Nine more SQLite CVEs
      (CVE-2026-156327..156335) were published on 2026-12-20 with no
      details yet.
  - **Not reachable before this change, either.** Every one needs an FTS5
    virtual table. An attacker gets one only by running their own SQL or by
    planting a crafted database file. qbitread's SQL is all fixed and
    parameterised, and its database sits in the `0700` data volume. The
    two other unfixed 8.5 SQLite CVEs don't apply: CVE-2026-119379 is in the
    session extension's C API, which Python never calls, and
    CVE-2026-119586 is in the `sqlite3` command-line shell, which the image
    does not include.
  - **The change: no connection can reach FTS5 code, even if one of those
    preconditions ever held.** There is no fixed library to install, so
    every connection now goes through `_HardenedConnection` in
    `app/database.py`, which:
    - turns on `SQLITE_DBCONFIG_DEFENSIVE`, blocking `writable_schema` and
      writes to `sqlite_dbpage` or shadow tables, the SQL ways to forge a
      schema or a corrupt index;
    - turns off `SQLITE_DBCONFIG_TRUSTED_SCHEMA`;
    - installs an authorizer that denies `CREATE VIRTUAL TABLE`, `DROP` of
      a virtual table, `ATTACH` and `DETACH`;
    - refuses to open a database whose `PRAGMA table_list` shows a virtual
      table. qbitread never creates one, so such a file has been tampered
      with. Startup fails with a clear error, and requests get a 500. The
      pragma runs under an authorizer that allows nothing else. Otherwise
      `table_list` would connect the virtual table to count its columns,
      and for FTS5 that reads the attacker's `_config` and structure
      records before the refusal (found by the security review of this
      change, and confirmed with a statement trace).
  - Tested with Debian's own `libsqlite3.so.0.8.6` taken from the image.
    Without the change, `CREATE VIRTUAL TABLE … USING fts5`, `ATTACH`, a
    `sqlite_dbpage` write, and opening a database holding an FTS5 table
    (including one named `users`) all succeeded. With it, each fails.
    Against a running instance, the admin bootstrap, login, `/me`, user
    create, password change (old session 401), role change, delete,
    refresh-rate read/write, the page routes, and logout with revocation
    all still work. A legacy `is_admin` database still migrates. Adding an
    FTS5 table to the live file made the next request fail with 500, and a
    restart refused to start. No password appeared in the log. Overhead is
    about 50 µs per connection.
  - When Debian ships a fixed `libsqlite3-0`, the release build's
    `apt-get upgrade` installs it with no change here.

- **2026-12-14 security audit — 1 Low and 1 Info code fix, dependency and
  image scan, housekeeping.**
  Scheduled weekly audit. GitHub's Dependabot and code-scanning alert APIs
  return 403 to the audit environment and secret scanning is blocked, and
  the repository has no security advisories. CodeQL's last runs (the
  2026-12-12 scheduled run on `main` and #90) all passed. The manual check:
  - `pip-audit` on `requirements.txt` and on the resolved 21-package tree
    (Python 3.12): 0 findings.
  - The OSV PyPI database (snapshot of 2026-12-13), matched against every
    resolved version: no advisory. No advisory for any of the 21 packages
    was published or changed since the 2026-12-07 audit.
  - The Rust lockfiles of the compiled wheels (`bcrypt` 5.1.0,
    `pydantic-core` 2.50.5; 129 crates), matched against the OSV crates.io
    database. **New this week:** three advisories against the `serde_json`
    1.0.151 inside `pydantic-core` (published 2026-12-06, no severity
    assigned, fixed in 1.0.156 / 1.0.157):
    - RUSTSEC-2026-0650: a `"$serde_json::private::RawValue"` key bypasses
      the 128-level nesting limit (stack overflow).
    - RUSTSEC-2026-0649: `RawValue` deserialized from a `Map` skips
      validation.
    - RUSTSEC-2026-0659: a non-ASCII key in a `bool`-keyed map gives a
      non-UTF-8 error message.

    None is reachable. `pydantic-core` parses JSON with `jiter`, and uses
    `serde_json` only for its serializer formatters and to build a
    `Number` from a Python int. It never deserializes JSON text with it.
    It is built without the `raw_value` feature, so the `RawValue` key has
    no special meaning there. No `pydantic-core` release ships a fixed
    `serde_json` yet (2.50.5 is the latest). The `url` 2.5.8
    (RUSTSEC-2026-0592) and `ctutils` 0.4.2 (RUSTSEC-2026-0385) notes from
    2026-12-07 still stand.
  - The base image's `dpkg` list, matched against the OSV Debian database:
    found DSA-6693-1 (glibc), fixed in #90 (entry below).
  - The OSV GitHub Actions database for the six workflow actions, and the
    OSV Go database for the pinned BuildKit v0.35.1: no advisory.
  - An independent code review of the backend, frontend, Dockerfile,
    compose files and workflow. Each finding below was reproduced against a
    running instance with a stub qBittorrent serving 40k torrents, before
    and after the fix.

  Apart from the glibc fix (#90), nothing is Critical, High or Moderate.
  - **Low: a deleted account's held `/api/torrents` send slots passed to
    the next account created.**
    - The per-account cap of 4 multi-chunk sends was keyed by `user.id`.
      `users.id` is `INTEGER PRIMARY KEY` without `AUTOINCREMENT`, so
      SQLite gives a deleted account's id to the next account created.
    - A deleted account's stuck sends keep their slots until its client
      disconnects (by design, 2026-12-07). So when a `user` account opened 4
      non-reading `GET /api/torrents` connections, and an admin deleted
      it (plausibly for that reason) and created a new account, the new
      account got 429 on every dashboard poll ("Cannot reach qBittorrent")
      for as long as the old sockets stayed open.
    - Reproduced: the new account got the old id and 429 three times in a
      row while the admin got 200. It recovered only after the old
      sockets closed.
    - The fix: slots are keyed by `(user.id, user.created_at)`.
      `created_at` has microsecond precision and is never reused, and a
      password change keeps it, so an account cannot reset its own cap. No
      schema change. Same test: the old account still got 429 on its 5th
      request, and the new account got 200 straight away. The 2026-12-07
      chunked-body regression test still passes (429 each round, file
      descriptors flat, 4 "send abandoned" lines, no tracebacks).
  - **Info: a `QBIT_HOST` without `http://` / `https://` still put its
    password in the log (the 2026-11-30 and 2026-12-07 redaction fixes were
    incomplete).**
    - `display_host` masks only a `scheme://user:pw@` userinfo. httpx
      accepts several malformed values without raising `InvalidURL`:
      `qbuser:pw@qbit:8080` (scheme `qbuser`), `http:/qbuser:pw@qbit`,
      `http:qbuser:pw@qbit` (no host), and any value with a leading
      space. Nor does it mask a password that starts with an unencoded
      `/`, `?` or `#` (optionally after digits): httpx reads
      `http://qbuser:/pw@qbit:8080` as host `qbuser` with the password in
      the path, so `InvalidURL` never fires. The startup `qBit target:`
      line logged all of these verbatim, and each failed poll logged
      `unsupported protocol 'qbuser://'` for the first.
    - Reproduced: the password appeared in the startup log for the first
      two forms and for `http://qbuser:/pw@…`.
    - The fix: `QBitClient` strips surrounding whitespace and accepts only
      an absolute `http`/`https` URL with a host, in which any `@` ends a
      userinfo httpx parsed (so it was masked). Anything else stops
      startup with the existing generic error, which names no value and is
      not chained. Same test: 0 copies of the password for every form. A
      value with a leading space now starts and is masked. Valid URLs (an
      uppercase scheme, IPv6, a userinfo) behave as before.
    - Needs a misconfiguration under which the app could not reach qBit
      anyway. Log only: nothing reached the browser.
  - **Reviewed, clean:**
    - Roles: a `user` session got 403 on all 7 admin endpoints and a
      redirect from `/admin`, and roles are always read from the DB.
    - Sessions: the JWT algorithm allow-list, the required `jti`, logout
      revocation, `token_version` rotation, and setup-race atomicity.
    - Requests: CSRF exemptions and `_route_path`; a no-cors `text/plain`
      POST to `/api/auth/setup` gets 422.
    - The rate limiter's XFF walk and IPv6 /64 buckets.
    - Data: `escHtml()` / `textContent` on every qBit-supplied string;
      `magnet_uri` and tracker passkeys never reach the browser; SQL is
      parameterised; static-file traversal is blocked.
    - Headers and CSP; the Dockerfile, compose and workflow hardening.
  - **Reviewed, no change:**
    - `fastapi` stays at 0.141.1. 0.166.0, 0.167.0 and 0.168.0
      (2026-12-09..11) add lifespan-scoped, `Annotated`-alias and
      context-manager dependencies, with no security fix, and still require
      `opentelemetry-api`.
    - `uvicorn` stays at 0.55.0. 0.56.0 (2026-12-07) adds
      `--limit-connection-max-age` and fixes HTTP/2 keep-alive and Unix
      socket cleanup. qbitread serves plain HTTP/1.1 over h11 on TCP, so
      none applies, and there is no advisory. Its source diff was reviewed.
    - `idna` 3.22 (2026-12-10) is resolved under the existing floor. It
      applies the Bidi rule to every label, with no advisory.
    - `httpx` 0.29.0 and `PyJWT` 2.15.1 stay untaken, as before.
    - Every direct dependency is still imported or run by the app.
  - **Docs and housekeeping:**
    - `requirements.txt`: the `fastapi` hold note now covers up to 0.168.0,
      and a note records why `uvicorn` 0.56.0 is not taken.
    - `.gitignore` now also ignores `docker-compose.override.yaml` and
      `compose.override.yml` / `.yaml`, which Compose v2 reads too and
      which usually hold real credentials. `.dockerignore` excludes the
      same names and `docs/` (README screenshots) from the build context.
    - README, SECURITY.md, CLAUDE.md and `.env.example` now state that
      `QBIT_HOST` must start with `http://` or `https://`, and CLAUDE.md
      records why the send-slot key includes `created_at`.
  - **Release note:** v1.7.7 (2026-11-30) predates #87, #88, #90 and this
    entry. Publish a release to ship them in the image.

- **2026-12-14 security audit — glibc 2.41-12+deb13u6 (DSA-6693-1;
  CVE-2026-136270, CVSS 7.8) is now guaranteed to ship, and the image has
  no setuid binaries.**
  - The `python:3.12-slim` tag (CPython 3.12.16, Debian 13.8, digest
    `sha256:5b5fe805…`) still carries glibc 2.41-12+deb13u5. Matching its
    `dpkg` list against the OSV Debian database found DSA-6693-1
    (2026-12-08), glibc 2.41-12+deb13u6, plus two CVEs fixed in that same
    version:
    - **CVE-2026-136270** (CVSS 3.1 7.8): `OUTPUT_CHARSET` is not removed
      from the environment of setuid (`AT_SECURE`) programs, so a local user
      who controls the environment can escalate through a standard setuid
      binary.
    - CVE-2026-84243 (7.0): `LANGUAGE` entries with `/` or `..` make gettext
      load a crafted `.mo` file.
    - DSA-6693-1's six CVEs: three `iconv` buffer over-reads (CP949,
      ISO-2022-CN-EXT, IBM1390/1399; 5.9 each), a wide `scanf` off-by-one
      (4.8), and double frees on allocation failure in `regcomp`/`regexec`
      and `glob` (3.7 each).
    - OpenSSL 3.5.9, libzstd and shadow (DSA-6682-1, -6657-1, -6661-1, from
      the 2026-12-07 audit) are also still in the tag.
  - **Not reachable in qbitread.** CVE-2026-136270 needs an attacker who can
    set the environment and run a setuid program inside the container. The
    app runs no subprocesses, and the shipped compose files set
    `no-new-privileges`, under which setuid bits are ignored. Python's
    `gettext`, codecs, `re` and `glob` do not call the affected glibc
    functions.
  - **The gap this closes: the image's security upgrade could silently do
    nothing.** The runtime stage's plain `apt-get update` exits 0 when it
    cannot fetch an index (a debian-security outage, a DNS failure), so
    `apt-get upgrade` installed nothing and the build still passed.
    Reproduced with the mirror unreachable: the old step built
    "successfully" with libc6 2.41-12+deb13u5. It now runs
    `apt-get update --error-on=any`, and the same build fails (exit 100)
    instead of shipping a vulnerable glibc or OpenSSL.
  - **Defence in depth: no setuid/setgid binaries.** The base image has 11
    (`su`, `mount`, `umount`, `passwd`, `chfn`, `chsh`, `gpasswd`, `newgrp`,
    and setgid `chage`, `expiry`, `unix_chkpwd`). A new step after the
    upgrade strips every bit and fails the build if one remains. That
    leaves CVE-2026-136270 and any future `AT_SECURE` bug in glibc with
    nothing to target, even when the image runs without
    `no-new-privileges` (a plain `docker run`, or an orchestrator that
    does not set it).
  - Tested: the patched image built with the apt steps stubbed (the sandbox
    cannot reach deb.debian.org). It has 0 setuid/setgid files, and it
    served login, `/api/torrents` and `/api/transfer` as `appuser` with a
    read-only rootfs, `cap_drop: ALL` and `no-new-privileges`. The qBit
    password did not appear in the log.
  - **Release note:** v1.7.7 (2026-11-30) was built before the runtime
    upgrade step (#88) existed, so it still ships glibc 2.41-12+deb13u5 and
    OpenSSL 3.5.9. Publish a release to ship this fix.

- **2026-12-07 security audit — 1 Low and 2 Info code fixes,
  `pydantic-settings` 2.16.4, housekeeping.**
  Scheduled weekly audit. GitHub's Dependabot, code-scanning and
  secret-scanning alert APIs are not exposed to the audit environment (403).
  CodeQL's last runs on `main` (2026-12-05) all passed. The manual check:
  - `pip-audit` on `requirements.txt`, before and after: 0 findings.
  - The OSV PyPI database (snapshot of 2026-12-06), matched against every
    resolved version and the newer releases weighed below: no advisory
    affects any of them. The only change since 2026-11-30 is that
    GHSA-6q48-6c7w-9gw2 (certifi) was assigned CVE-2026-144304; the
    existing floor already closes it.
  - **New this week:** the Rust lockfiles of the compiled wheels, matched
    against the OSV crates.io database. This found the PyO3 0.26.0 inside
    `bcrypt` 5.0.0 (fixed in #87, entry below). `pydantic-core` 2.50.5
    bundles `url` 2.5.8, affected by RUSTSEC-2026-0592 / GHSA-hrj5-67jp-wqp9
    (stack overflow in `Url::origin()` on deeply nested `blob:` URLs; no
    severity assigned). Not reachable: pydantic-core never calls
    `Url::origin()`, and qbitread declares no URL fields. No pydantic-core
    release ships `url` 2.5.9 yet.
  - **New this week:** the image's `dpkg` list, matched against the OSV
    Debian 13 database. This found OpenSSL 3.5.9 and two other stale
    packages (fixed in #88, entry below).
  - The OSV GitHub Actions database for the six workflow actions: no
    advisory. Every SHA pin still matches its tag, and all are the latest
    tags except `actions/checkout`, which stays on v6.1.0 as before.
  - The `python:3.12-slim` base image: CPython 3.12.16 on Debian 13.8,
    tag rebuilt 2026-11-28.
  - An independent code review of the backend, frontend, Dockerfile,
    compose files and workflow. Each finding below was reproduced against a
    running instance with a stub qBittorrent serving 40k torrents (an
    11 MB `/api/torrents` body), before and after the fix.

  Apart from the two image fixes (#87, #88), nothing is Critical, High or
  Moderate.
  - **Low: one account could still pile up stuck connections on
    `/api/torrents` (the 2026-11-23 fix was incomplete).**
    - After the 60 s send deadline, the send keeps its slot until the client
      disconnects, by reading `receive()` until `http.disconnect`. That
      `receive` passes through `BodySizeLimitMiddleware`, which raises a 413
      once a chunked request body passes 64 KiB. A GET sent with
      `Transfer-Encoding: chunked` has no `Content-Length`, so the
      up-front check misses it, and nothing reads that body before the wait
      loop does.
    - So a `user` account that sent each `GET /api/torrents` with a 70 KB
      chunked body and never read the response got its slot back at every
      deadline, while the `BaseHTTPMiddleware` layers kept the connection
      open. That is 4 more stuck sockets (and their queued chunks) per
      minute without limit, plus an "Exception in ASGI application"
      traceback each.
    - Reproduced with the deadline shortened to 3 s: 200 again after each
      deadline, with server fds at 13 → 17 → 21 over 3 rounds. A plain GET
      got 429, as designed.
    - The fix: only `http.disconnect` ends the wait, and an exception from
      `receive()` is swallowed. Each call consumes a real message, so the
      loop cannot spin. Same test: 429 after every deadline over 4 rounds,
      fds flat at 17, no tracebacks, about 1 CPU tick in 3 s during the
      wait, and 200 again as soon as the client closes its sockets.
    - Reachable on a directly published port. nginx's default request
      buffering turns the chunked body into a `Content-Length` one, which
      gets an immediate 413.
  - **Info: a badly encoded `QBIT_HOST` password reached the startup log.**
    - An unencoded `/`, `?` or `#` in a `user:password@` part makes httpx
      raise `InvalidURL: Invalid port: '<start of the password>'`, and
      uvicorn logs that traceback. `display_host` cannot mask a userinfo
      it cannot find. Reproduced: 2 copies of the password prefix in the
      log.
    - `QBitClient` now re-raises it as a generic `ValueError` that names no
      value, without chaining. Same test: 0 copies. The app still refuses
      to start, and a valid `QBIT_HOST` is unaffected.
  - **Info: the release workflow ran floating helper images.**
    `setup-qemu-action` defaults to `docker.io/tonistiigi/binfmt:latest`,
    which runs privileged on the runner and installs the emulator for every
    arm64 build step. buildx defaults to `moby/buildkit:buildx-stable-1`,
    which runs every build step and pushes with the GHCR token. Both are now
    pinned by digest, like the actions: binfmt `qemu-v10.2.3` (today's
    `:latest`) and BuildKit `v0.35.1` (today's `buildx-stable-1`, no OSV
    advisory). Both references were pulled by digest, and a buildx builder
    bootstrapped with the pinned BuildKit image.
  - **Reviewed, clean:** CSRF and rate-limit path matching (absolute-form
    targets, `//`, `/./`, `..`, percent-encoding, trailing slashes and a
    lowercase method all give 403, 404 or 405), static-file traversal,
    roles (read from the DB), `jti` / `token_version` revocation, the
    algorithm allow-list, cookie flags, setup-race atomicity, login timing,
    SQL parameterisation, `escHtml()` on every qBit-supplied string, and the
    Dockerfile and compose hardening.
  - **`pydantic-settings` 2.16.3 → 2.16.4** (2026-12-03, no advisory).
    Secret files are now opened component by component beneath
    `secrets_dir` without following links, which closes a swap-after-check
    race. `secrets_dir_max_size` is enforced on the bytes actually read,
    and a CLI value can no longer inject sibling JSON keys. Not reachable:
    qbitread sets no `secrets_dir` and uses no CLI source. Bumped
    defensively, as with 2.16.3. Config loading behaves the same: CSV and
    JSON `TRUSTED_PROXIES`, the host-name and `JWT_ALGORITHM` errors (no
    env value echoed), and `.env` loading.
  - **Reviewed, no change:**
    - `fastapi` stays at 0.141.1. 0.165.1 and 0.165.2 (2026-12-03/05)
      only change OpenAPI schemas for file uploads.
    - `idna` 3.21 (2026-12-04) is resolved under the existing floor. It
      adds a fast path for plain LDH labels and clearer type errors, with
      no advisory.
    - `httpx` 0.29.0 and `PyJWT` 2.15.1 stay untaken, as before.
    - The resolved tree is still 21 packages. Only `bcrypt` and
      `pydantic-settings` changed.
  - **Docs and housekeeping:**
    - `requirements.txt`: added the CVE IDs assigned since each advisory
      was recorded (CVE-2026-144304 certifi, CVE-2026-48817 /
      CVE-2026-48818 starlette, CVE-2026-58203 pydantic-settings), and
      brought the `fastapi` hold note up to 0.165.2.
    - `.gitignore` / `.dockerignore` now ignore TLS private keys and
      keystores (`*.pem`, `*.key`, `*.p12`, `*.pfx`), for example a
      reverse proxy's, kept next to the compose file.
    - The 2026-11-23 and 2026-11-30 entries' release notes now say their
      fixes shipped in v1.7.7.
  - **Release note:** v1.7.7 (2026-11-30) predates #87, #88 and this entry.
    Publish a release to ship them in the image.

- **2026-12-07 security audit — the image now applies Debian security
  updates at build time (OpenSSL 3.5.9 → 3.5.10, CVSS up to 8.1).**
  - The `python:3.12-slim` tag (Debian 13.8, last rebuilt 2026-11-28) still
    carries OpenSSL 3.5.9, libzstd 1.5.7+dfsg-1 and shadow 1:4.17.4-2.
    Matching the image's `dpkg` list against the OSV Debian 13 database found
    three DSAs it has not picked up:
    - **DSA-6682-1** (2026-12-04), OpenSSL 3.5.10, 12 CVEs. Two score above
      7.5: CVE-2026-95691, a use-after-free on a retransmitted QUIC CRYPTO
      frame (CVSS 3.1 8.1), and CVE-2026-107493, a use-after-free in
      `PEM_X509_INFO_read_bio_ex()` after a failed read into a caller's
      existing stack (7.7). Six more score 7.5 (QUIC and CMS DoS, DANE
      client NULL dereference, AES-GCM-SIV AAD and IV flaws).
    - **DSA-6657-1**, libzstd: CVE-2026-124851, internal buffer disclosure
      (3.7).
    - **DSA-6661-1**, shadow: CVE-2026-135901, `newuidmap` / `newgidmap`
      race (4.4).
  - Not reachable in qbitread. Python's `ssl` module is a TLS client used
    only for an `https://` `QBIT_HOST`: it uses no QUIC, CMS, DANE or
    AES-(GCM-)SIV. It loads the CA bundle through OpenSSL's own file
    loader, which never passes an existing stack (the case the PEM advisory
    excludes). qbitread uses neither zstd nor the setuid map helpers.
  - The fix: the runtime stage (now named `runtime`) runs `apt-get update &&
    apt-get upgrade -y` before anything else. The release workflow sets
    `no-cache-filters: runtime`, so the GHCR registry cache cannot replay an
    upgrade layer from an earlier release. The builder stage (pip install)
    is still cached.
  - Tested locally as far as the sandbox allows: deb.debian.org is blocked
    there, so the upgrade step ran as a no-op, and the image built and
    served login, `/api/torrents` and `/api/transfer` as `appuser`, with
    a read-only rootfs, `cap_drop: ALL` and `no-new-privileges`. The
    release runner reaches the Debian mirror, as the builder stage's
    `apt-get install` already depends on that.

- **2026-12-07 security audit — `bcrypt` 5.0.0 → 5.1.0 (High, CVSS 8.7, in
  a bundled Rust crate).**
  - The `bcrypt` 5.0.0 wheels statically link PyO3 0.26.0 (confirmed from the
    crate paths in the installed `_bcrypt.abi3.so`). PyO3 below 0.29.0 is
    affected by GHSA-36hh-v3qg-5jq4 / RUSTSEC-2026-0176 (out-of-bounds read
    in the `PyList` / `PyTuple` iterators' `nth()` / `nth_back()`; High,
    CVSS 4.0 8.7) and GHSA-chgr-c6px-7xpp / RUSTSEC-2026-0177
    (`PyCFunction::new_closure` without a `Sync` bound; Moderate, 6.3).
  - `pip-audit` and the OSV PyPI database do not report these: they are
    filed against the Rust crate. This audit is the first to match the Rust
    lockfiles of qbitread's compiled wheels (bcrypt, pydantic-core) against
    the OSV crates.io database.
  - Not reachable: bcrypt's extension takes bytes arguments only, and
    iterates no list or tuple and creates no closure. Patched anyway, as
    the score is above 7.5 and the code ships in the image.
  - 5.1.0's `manylinux_2_34` wheels (amd64 and arm64, the ones
    `python:3.12-slim` installs) embed PyO3 0.30.1. Its only code change is
    stricter salt parsing. A hash made by 5.0.0 verifies under 5.1.0, the
    72-byte limit is unchanged, and the app smoke test passed (login,
    CSRF, role checks, ratio withheld from `user`, logout revocation,
    login limit, no qBit password in the log).
  - 5.1.0's lockfile adds ctutils 0.4.2 (RUSTSEC-2026-0385, non-constant-time
    mask generation, no severity assigned). It is reached only through
    `digest` in `bcrypt.kdf()`, which qbitread never calls; `hashpw` /
    `checkpw` use blowfish and `subtle`.

- **2026-11-30 security audit — 1 Low and 1 Info code fix, `uvicorn`
  0.55.0.**
  Scheduled weekly audit. GitHub's Dependabot and code-scanning alert APIs
  are not exposed to the audit environment, so the check was manual:
  - `pip-audit` on `requirements.txt` and on the resolved 21-package tree,
    before and after: 0 findings.
  - The OSV PyPI database (snapshot of 2026-11-29), matched against every
    resolved version and against the newer releases weighed below: no
    advisory affects any of them. No advisory for any of the 21 packages
    was published or changed since the 2026-11-23 audit.
  - The OSV GitHub Actions database for the six workflow actions: no
    advisory.
  - The `python:3.12-slim` base image: still CPython 3.12.16 (tag rebuilt
    2026-11-28). The tag floats, so a release build picks it up.
  - A code review of the backend and frontend. Each finding below was
    reproduced against a running instance with a stub qBittorrent, before
    and after the fix.

  No CVE above 7.5, and nothing Critical, High or Moderate.
  - **Low: a `user:password@` in `QBIT_HOST` was written to the log.**
    - httpx sends a `QBIT_HOST` userinfo as HTTP Basic auth, so it works
      for a qBit behind an authenticating proxy, and it is a credential.
    - It reached the log three ways: the startup `qBit target:` line,
      httpx's own `HTTP Request: GET <url>` INFO line on every upstream
      call (every dashboard poll), and the `raise_for_status()` message
      logged on every upstream HTTP error.
    - Reproduced with `QBIT_HOST=http://bob:<pw>@…` and an upstream that
      returns 500: 6 copies of the password in the log after one login
      and two dashboard requests.
    - The fix: the startup line logs `QBitClient.display_host`
      (userinfo masked as `***@`); upstream errors are raised as
      `qBittorrent returned HTTP <status> for <path>`; and the `httpx`
      logger is held at WARNING, which also drops one INFO line per
      upstream request. Same test: 0 copies, on the error path and the
      healthy path, and the admin "Retry Login" button still works.
    - Logs only: the password never reached the browser, and the 502
      body stayed generic.
  - **Info: `JWT_ALGORITHM` accepted any string.**
    - The PyJWT advisory reachability notes in `requirements.txt` rely on a
      single symmetric algorithm. Nothing enforced that, and `none` or
      `RS256` made every login 500 (`InvalidKeyError`) instead of failing
      at startup.
    - Now a `Literal["HS256", "HS384", "HS512"]`. Anything else stops
      startup with a config error that does not echo any env value.
      Documented in the README.
  - **`uvicorn` 0.54.0 → 0.55.0** (2026-11-28, no advisory).
    - 0.54.0 wrote a raw `"` from the query string into the access-log
      request line, so a client could break the line's quoting for log
      parsers. Reproduced: `GET /login?x"-200-OK"injected` was logged
      as-is. 0.55.0 logs `%22`.
    - Its other changes don't touch qbitread's h11 path: the WebSocket
      upgrade ordering fix, httptools OWS trimming, and zttp target
      checks. It also drops Python 3.10; the image runs 3.12.
    - Same 21-package resolve otherwise. A 26-check smoke run passed on
      0.55.0, covering headers/CSP, CSRF, both 413 paths, role checks,
      ratio withheld from `user`, browser-auth 404, logout revocation and
      the login limit.
  - **Reviewed, no change:**
    - `httpx` stays at 0.28.1. 0.29.0 (2026-11-26) only drops Python 3.10
      and exports `FunctionAuth`; the source diff is otherwise message
      typo fixes. A hold comment is now in `requirements.txt`.
    - `fastapi` stays at 0.141.1, and 0.165.0 is still the latest.
      `PyJWT` 2.15.1 stays deliberately untaken.
    - Every other resolved package has had no release since the last
      audit. `certifi` 2026.11.20 was already resolved.
  - **Reviewed, clean:** auth and revocation (role checks read the DB
    role, not the JWT claim), CSRF, the body limit, headers and CSP, the
    rate limiter, the shared-body send path, browser-auth gating, SQL,
    `innerHTML` sinks (every qBit-supplied string goes through
    `escHtml()`), the Dockerfile, the compose files and the workflow.
  - **Docs and housekeeping:**
    - README documents `JWT_ALGORITHM` and the `QBIT_HOST` userinfo.
    - SECURITY.md and CLAUDE.md describe the log rule and the algorithm
      allow-list.
    - `.gitignore` / `.dockerignore` now ignore SQLite journal and WAL
      sidecars (`*.db-journal`, `*.db-wal`, `*.db-shm`), which hold DB
      pages, bcrypt hashes included.
  - **Release note:** shipped in v1.7.7 (2026-11-30), together with the
    four previous audits' fixes.

- **2026-11-23 security audit — 2 Low and 1 Info code fixes, no
  dependency changes.**
  Scheduled weekly audit. GitHub's Dependabot alert API is not exposed to
  the audit environment, so the check was manual:
  - `pip-audit` on `requirements.txt` and on the resolved 21-package tree:
    0 findings.
  - The OSV PyPI database (snapshot of 2026-11-22), matched against every
    resolved version: no advisory affects one. No advisory for any of the
    21 packages has been published or changed since the 2026-11-16 audit.
  - The OSV GitHub Actions database and upstream tags for the six workflow
    actions.
  - The `python:3.12-slim` base image, which is CPython 3.12.16 (built
    2026-11-08).
  - An independent code review. Every finding was reproduced against a
    running instance with a stub qBittorrent serving 40k torrents (an
    11 MB `/api/torrents` body), before and after the fix.

  No CVE above 7.5, and nothing Critical, High or Moderate.
  - **Low: the slow-reader fix from the 2026-11-16 audit did not bound
    memory.**
    - What happened at the 60 s send deadline: the account's slot was
      freed, but the body was not. The three `BaseHTTPMiddleware` layers
      above the endpoint stay blocked on uvicorn's send while the client
      holds the socket open without reading, and uvicorn has no write
      timeout.
    - Why the body stayed pinned: the `ConnectionAbortedError` raised at
      the deadline was held by starlette, and its traceback still
      referenced the body.
    - Impact: one `user` account could pin 4 more full bodies and 4 more
      sockets every minute, without limit. That contradicted SECURITY.md's
      "at most a few bodies, for at most a minute".
    - Reproduced with the deadline shortened to 2 s: over 5 rounds, pinned
      bodies grew from 21.7 MB to 152.1 MB, RSS from 117 MB to 280 MB, and
      open sockets from 5 to 25. The account still got fresh 200s after
      each deadline.
    - The fix: at the deadline the body is released at once, and the send
      keeps its slot until the client disconnects, then returns. Same test
      now: 0 MB pinned after every deadline, the account held at 4 stuck
      sends (429 beyond that), and other users served normally. The
      account recovers as soon as its sockets close.
    - An abandoned send now logs one warning instead of an "Exception in
      ASGI application" traceback.
  - **Low: login rate-limit bypass behind a proxy that adds its own
    `X-Forwarded-For` line.**
    - Cause: the limiter read only the first `X-Forwarded-For` header line.
      HAProxy's `option forwardfor` (and any proxy configured to add a
      header rather than extend it) appends a separate line after the
      client's. The right-most-hop walk therefore ran on the line the
      client wrote, so the client picked its own bucket.
    - Reproduced with a trusted appending proxy on loopback: 8 wrong
      passwords with a rotating client line, no 429.
    - All lines are now joined in order (RFC 9110 §5.3) before the walk.
      Same test: 429 from the 6th attempt.
    - nginx, Traefik and Caddy merge into one line and were not affected.
  - **Info: a server `root_path` switched off CSRF and the login limit.**
    - Cause: uvicorn prepends `--root-path` / `UVICORN_ROOT_PATH` to
      `scope["path"]`, while routing strips it again. Both middlewares
      matched the raw path, so `/qbit/api/...` matched neither `/api/` nor
      the login path.
    - Reproduced with `root_path=/qbit`: 7 bad logins without a 429, and an
      admin `POST /api/auth/users` with no CSRF token returned 201.
    - Both now match on `_route_path()`, which mirrors starlette's
      `get_route_path()` and is still never `request.url.path`. Same test:
      429 and 403.
    - No shipped config sets a root path, and SameSite=Strict cookies
      still stopped cross-site CSRF.
  - **Reviewed, no change:**
    - `fastapi` stays at 0.141.1. 0.163.2 is a refactor; 0.164.0 and
      0.165.0 (2026-11-18) add opt-in request-body and form-parsing limits.
      qbitread already caps bodies at 64 KiB and parses no forms. 0.142.0+
      still has the hard `opentelemetry-api` dependency.
    - `pydantic` 2.14.4 / `pydantic-core` 2.50.5 (2026-11-19) are resolved
      under the existing `>=2.14.2` floor. They bump jiter for a memory
      regression, with no advisory. qbitread never uses pydantic's JSON
      parser: FastAPI and httpx both use stdlib `json`.
    - `certifi` 2026.11.20 is resolved under the existing floor. It drops 5
      roots (Buypass Class 2/3, Certigna, QuoVadis 1 G3/3 G3) and adds
      none, with no advisory.
    - `annotated-doc` 0.0.7 has no advisory.
    - starlette, uvicorn, httpx, httpcore, h11, anyio, idna, PyJWT, bcrypt,
      aiosqlite and pydantic-settings have had no new release.
    - `PyJWT` 2.15.1 stays deliberately untaken (see `requirements.txt`).
    - Release-workflow actions: there are no new tags and no advisories.
      `actions/checkout` stays on v6.1.0, which carries the v7
      `pull_request_target` backport. v7.0.1 adds no advisory fix: it
      regex-escapes a value in credential-config cleanup, trims only ASCII
      whitespace from branch names, and skips the fork-PR check for
      default inputs.
  - **Reviewed, clean:**
    - The shared-fetch and render caches: errors are not cached, there is
      no cross-role ratio leak, and cancellation and `close()` behave.
    - The per-account send counter: it does not leak on RST, FIN or
      deadline. `Content-Length` matches, and ratio is `null` for `user`
      in every path.
    - `TRUSTED_PROXIES` validation and `bootstrap_admin()`.
    - Auth and revocation, CSRF, the body limit (both Content-Length and
      chunked), headers and CSP, admin role checks, browser-auth gating,
      SQL, `innerHTML` sinks, the Dockerfile, the compose files and the
      workflow.
  - **Docs and housekeeping:**
    - The README architecture diagram now lists `BodySizeLimit`.
    - SECURITY.md and CLAUDE.md describe the new deadline and XFF
      behaviour and the `_route_path()` rule.
    - The `fastapi` hold comment in `requirements.txt` now covers 0.165.0.
    - `.gitignore` / `.dockerignore` now ignore editor swap files and
      Claude Code local settings.
  - **Release note:** shipped in v1.7.7 (2026-11-30), together with the
    2026-11-02, 2026-11-09 and 2026-11-16 audit fixes.

- **2026-11-16 security audit — code-review fixes (1 Low, 3 Info),
  `pydantic-settings` 2.16.3 and a release-workflow action bump.**
  Scheduled weekly audit. GitHub's Dependabot alert API is not exposed to
  the audit environment, so the check was manual. It covered `pip-audit` on
  `requirements.txt` (0 findings before and after), every PyPI release
  since the 2026-11-09 audit for all 21 resolved packages, the upstream
  advisory pages (starlette, uvicorn, fastapi, PyJWT, pydantic-settings)
  and an independent code review. No CVE above 7.5 affects qbitread, and
  nothing Critical, High or Moderate was found.
  - **Low: a slow-reading client could pin one full `/api/torrents` body
    per second.** This was left over from the 2026-11-09 memory fix. The
    shared body went to uvicorn in one piece, so it sat whole in the
    socket's write buffer until the client read it, and uvicorn has no
    write timeout. A `user` account opening non-reading sockets therefore
    pinned a fresh body (8 MB with 40k torrents) for every second it kept
    going. Reproduced: 10 sockets, one every 1.1 s, pinned 40.8 MB.
    `/api/torrents` now sends through `_SharedBodyResponse`:
    - the body goes out in 64 KiB chunks, so uvicorn's write flow control
      makes the send wait;
    - a send unfinished after 60 s is abandoned and the connection is
      closed;
    - one account may have at most 4 multi-chunk sends in progress, and
      more get 429. Single-chunk bodies are exempt, so a burst of small
      responses (several tabs served by one shared fetch) is never
      refused.

    Same test now: peak 0.79 MB. Sockets 5–8 got 429, and another user was
    served normally throughout. Normal reads are byte-complete
    (`Content-Length` matches), and ratio is still `null` for `user`.
    **Residual:** a connection dropped at the deadline can keep up to about
    128 KiB in its socket buffer until the client goes away. Any uvicorn
    response has that property, and a buffering reverse proxy (nginx's
    default) absorbs it entirely.
  - **Info: a malformed `TRUSTED_PROXIES` entry silently disabled every
    later entry.** A bad CIDR such as `10.0.0.0/33` made the trust check
    bail out of the whole list, so every client shared the proxy's
    login-limit bucket. A spelled-out IPv6 entry (`0:0:0:0:0:0:0:1`) never
    matched, because single IPs were compared as strings. Entries are now
    validated and normalised to networks at startup. Matching is network
    membership, and IPv4-mapped peers are handled as `_bucket()` handles
    them. **Upgrade note:** a malformed entry or a host name (never
    supported) now stops startup with `TRUSTED_PROXIES entry '…' is not
    an IP address or CIDR network`, instead of being silently ignored.
  - **Info: bcrypt ran on the event loop during the startup bootstrap.**
    `bootstrap_admin()` now hashes and verifies through
    `run_in_threadpool`, like every request path. That only mattered for
    CLAUDE.md's "never on the event loop" rule, since uvicorn is not yet
    accepting connections at that point.
  - **Info: an idle app kept up to three raw torrent lists and two
    rendered bodies in memory.** Entries in the client cache and the
    render cache are now dropped 1 s after they are created. Verified:
    both caches are empty once polling stops, whereas master kept 2 bodies
    and the last list.
  - **`pydantic-settings` 2.16.1 → 2.16.3.** 2.16.3 (2026-11-13) stops
    the plain `SecretsSettingsSource` following symlinks out of
    `secrets_dir`. That is the same flaw as GHSA-4xgf-cpjx-pc3j (fixed in
    2.14.2 for the nested source only). No advisory ID is assigned.
    **Not reachable:** qbitread sets no `secrets_dir`. Bumped defensively,
    with requirements unchanged and the same 21-package resolve.
  - **`docker/login-action` v4.7.0 → v4.8.0** (SHA-pinned). The release
    changes the default Docker Hub OIDC token lifetime and bumps
    dependencies, with no advisory. It keeps the release workflow on the
    latest tags; `actions/checkout` stays on v6.1.0, as before.
  - **Reviewed, no change:**
    - `fastapi` stays at 0.141.1. 0.162.3 to 0.163.1 (2026-11-10 to
      2026-11-15) carry no security fix: cancellation-cleanup bug fixes,
      Python 3.10 dropped, and a new `Depends(max_concurrency=…)`.
    - `annotated-doc` 0.0.6 is already resolved, and `click` 8.5.1 is
      unchanged.
    - starlette, uvicorn, httpx, httpcore, h11, anyio, idna, certifi,
      pydantic, PyJWT, bcrypt and aiosqlite have had no new release or
      advisory.
    - The `python:3.12-slim` base image tag floats, so each release build
      picks up Debian and CPython patches.
  - **Reviewed, clean:** the shared-fetch cache. Checks covered role
    isolation (30 mixed-role parallel requests made 1 upstream fetch with
    no ratio leak) and errors not being cached. They also covered
    cancellation (the first waiter cancelled, all waiters cancelled, an
    orphaned fetch joined, `close()`) and client disconnect. Also clean:
    the rest of the 2026-11-09 changes, auth and revocation, CSRF, the
    body limit, headers and CSP, admin routes, browser-auth gating, SQL,
    `innerHTML` sinks, the rate limiter, Docker, compose and the workflow.
  Validated with the reviewer's harness against a stub qBittorrent,
  re-run against the fixed tree: the cache and role checks, the
  cancellation unit tests and the disconnect test. Also checked:
  - the 40k-torrent slow-reader test, before and after;
  - an 8-case `TRUSTED_PROXIES` matrix, including that the bad-entry error
    does not echo `ADMIN_PASSWORD`;
  - the login rate limit with and without trusted loopback proxies;
  - the bootstrap placeholder warning through the threadpool;
  - `pip-audit -r requirements.txt`: no known vulnerabilities.

- **2026-11-09 audit — application code fixes from the independent code
  review (3 Low, 2 Info).**
  The review found nothing Critical, High or Moderate. It reproduced each
  issue below against a running instance with a stub qBittorrent.
  - **Low: uvicorn's own proxy-header handling bypassed the login rate
    limit.** uvicorn trusts `X-Forwarded-For` from `127.0.0.1` / `::1` by
    default and rewrites the client address from it before qbitread's
    `TRUSTED_PROXIES` check runs, even when `TRUSTED_PROXIES` is empty. Any
    deployment whose direct peer is loopback and passes the client's
    header through (TCP/stream proxies, SSH or ngrok-style tunnels,
    sidecars sharing the network namespace) let a client pick a fresh
    rate-limit bucket per attempt. Reproduced: 12 wrong passwords with
    rotating headers never hit 429. The Dockerfile CMD and the documented
    dev command now pass `--no-proxy-headers`, so `TRUSTED_PROXIES` is the
    only way to trust the header. The default Docker bridge setup was not
    affected. **Upgrade note:** if you run uvicorn yourself behind a proxy
    on the same host, set `TRUSTED_PROXIES=127.0.0.1,::1`.
  - **Low: any logged-in user could exhaust memory through
    `/api/torrents`.** Every request made its own upstream fetch and built
    and serialised its own copy of every torrent. With a 20k-torrent
    qBittorrent, 30 parallel requests from a `user` account took the app
    from 144 MB to 820 MB and stalled every user for 8 s. `QBitClient` now
    shares one in-flight fetch between concurrent callers and reuses the
    result for 1 s, below the 2 s minimum refresh rate. `/api/torrents`
    reuses one rendered body per ratio visibility. Same test now: 1
    upstream fetch instead of 30, 205 MB, 2.1 s, and a byte-identical
    response. Errors are not cached, and ratio is still withheld from
    `user` accounts.
  - **Low: a deleted bootstrap admin came back on every restart.** With
    `ADMIN_PASSWORD` set, startup re-created `ADMIN_USERNAME` whenever it
    was missing. An admin who deleted that shared account (for example
    because the env password leaked) silently got it back, password
    included. The bootstrap now runs only while the `users` table is
    empty. Otherwise it logs a warning and leaves the account deleted.
  - **Info: a config error could print secrets to the log.** A
    `ValueError` from the settings validator (e.g. the placeholder
    `SECRET_KEY`) made pydantic echo the head and tail of the raw input,
    which can include `ADMIN_PASSWORD`. Settings now use
    `hide_input_in_errors=True`.
  - **Info: data-dir permissions were looser than intended.** `config.py`
    created the data dir 0755 before `database.py`'s 0700 could apply.
    The DB file was created 0644 (bcrypt hashes world-readable on
    bare-metal installs), and an existing `.secret_key` was never checked.
    A new data dir is now 0700 (in the image too), a new DB 0600, and a
    looser `.secret_key` is tightened to 0600 at startup. Existing DB
    files are left as they are.
  - **Reviewed, clean:** the 2026-11-02 changes (logout revocation, the
    `jti` check in `user_from_token()`, revoked-token purging, the bytes
    CSRF compare). Also clean: the CSRF exemptions, a 25-way setup race
    (one admin created), login timing (no user enumeration), admin-only
    routes, SQL parameterisation, `innerHTML` sinks, static path traversal,
    passkey stripping and generic error bodies. All six workflow actions
    are SHA-pinned to their tags.
  Validated with a 23-check regression script, including the bypass
  reproduced against uvicorn without the flag, and a 17-check smoke run:
  headers, CSRF, 413, 422, browser-auth 404, role checks, logout
  revocation. The image was also built from the repo Dockerfile and run
  with `read_only`, `cap_drop: [ALL]` and `no-new-privileges`. As in the
  last audit, the sandbox cannot reach the Debian mirror, so the apt
  build-tools step was skipped (bcrypt installs from its wheel). In the
  container: `--no-proxy-headers` in the CMD, a 0700 `/app/data`, 0600 DB
  and key, and the login limit holding against rotating
  `X-Forwarded-For` from loopback.

- **2026-11-09 security audit — new security floors for three unpinned
  transitive deps: `h11>=0.16.0` (Critical, CVSS 9.1), `anyio>=4.14.2`
  (Critical, CVSS 4.0 9.3) and `idna>=3.15` (Moderate).**
  Scheduled weekly audit. GitHub's Dependabot alert API is not exposed to
  the audit environment, so the check was manual. It covered `pip-audit` on
  `requirements.txt` and on the fully resolved environment (0 findings),
  and a scan of the PyPI advisory data for **every** release of each
  transitive dependency. It also covered the upstream repo advisory pages
  (starlette, uvicorn, fastapi, pydantic, pydantic-settings, httpx, h11,
  anyio, PyJWT, certifi) and a review of every release since the
  2026-11-02 audit.
  - **The gap:** `pip-audit` only checks what a fresh resolve picks today.
    That is anyio 4.16.0, h11 0.16.0 and idna 3.20, all of them patched.
    But `requirements.txt` did not *require* those versions. A dry-run
    resolve accepted `anyio==4.14.1`, `h11==0.14.0` (through `httpcore
    1.0.8`) and `idna==3.14` without complaint, so a stale resolver, a
    cached build layer or a pinned downstream install could ship them. Each
    now has a floor, using the same reasoning as the existing `certifi` and
    `pydantic` floors. The fresh-resolve set is unchanged.
  - **h11 `>=0.16.0`** — GHSA-vqfr-h8mv-ghfj / CVE-2025-43859 (Critical,
    CVSS 9.1). h11 accepted malformed chunked-encoding bodies, which
    enables request smuggling behind a reverse proxy that parses them
    differently. **Reachable in principle:** qbitread runs plain `uvicorn`
    (no httptools), so h11 parses every incoming request. uvicorn itself
    only asks for `h11>=0.8`.
  - **anyio `>=4.14.2`** — the 2026-07-07 batch:
    GHSA-82r6-8w77-94w6 / CVE-2026-63374 (Critical, CVSS 4.0 9.3:
    `TLSStream` encodes IDN host names with IDNA 2003, so a certificate for
    the 2003 form passes validation), GHSA-3w57-8xmc-8v26 / CVE-2026-63349
    (High, CVSS 4.0 7.0: `open_process()` mishandles `extra_groups`), and
    GHSA-5p39-cfhj-2xmp / CVE-2026-64847 (Moderate, 6.8: process-pool
    workers block on stderr). **Not reachable:** httpx IDNA-2008-encodes
    `QBIT_HOST` before httpcore passes it to `TLSStream.wrap()`. Checked:
    `httpx.URL("https://bücher.example").raw_host` is
    `b"xn--bcher-kva.example"`. qbitread never spawns processes.
  - **idna `>=3.15`** — GHSA-65pc-fj4g-8rjx / CVE-2026-45409 (Moderate,
    CVSS 4.0 6.9): crafted input makes `idna.encode()` slow, bypassing the
    CVE-2024-3651 fix. **Not reachable:** only the operator-set
    `QBIT_HOST` is ever IDNA-encoded.
  - **Reviewed, no change:** `fastapi` stays at 0.141.1. 0.162.1 and
    0.162.2 (2026-11-07) are docs and internal changes only. `pydantic`
    2.14.3 (2026-11-05) is performance and bug fixes with no advisory, and
    is already picked up under the `>=2.14.2` floor. `pydantic-settings`
    2.16.2, `typing-inspection` 0.4.5 and `click` 8.5.1 have no
    advisories. starlette, uvicorn, httpx, httpcore, certifi, PyJWT,
    bcrypt and aiosqlite have had no new release or advisory since the
    last audit.
  Validated: with the new floors, `pip install --dry-run -r
  requirements.txt` refuses each of `anyio==4.14.1`, `h11==0.14.0` and
  `idna==3.14`. A fresh resolve still produces the same 21 packages, and
  `pip-audit -r requirements.txt` reports no known vulnerabilities.

- **2026-11-02 security audit — new `pydantic>=2.14.2` floor (2026-10-29
  advisory batch, all Moderate), `certifi` floor raised to `2026.10.23`,
  and code-review fixes (1 Low, 2 Info).**
  Scheduled weekly audit. GitHub's Dependabot / code-scanning alert APIs
  were not reachable from the audit environment (HTTP 403), so the check
  was manual: `pip-audit` (PyPI advisory data) on `requirements.txt` and
  on the fully resolved environment, a review of every upstream release
  since the 2026-10-28 audit, and an independent code review.
  - **Low: logout did not revoke the session token.** Logout only
    cleared the browser's cookies. A copied `access_token` (from a shared
    browser profile, proxy logs or a plain-HTTP deployment) kept working
    for the rest of its 12 hours. Reproduced: after logout, replaying the
    old admin token returned 200. Every JWT now carries a random `jti`,
    and logout records it in a new `revoked_tokens` table. Rows are kept
    only until the token would have expired and are purged on logout and
    at startup. The jti is checked on every API request and page load,
    through one shared validator (`user_from_token()`) instead of two
    copies. Only the session that logs out is revoked; the account's other
    devices stay signed in. Password change still revokes them all.
    **Upgrade note: tokens issued before this release have no `jti` and
    are rejected, so everyone signs in once.**
  - **Info: a non-ASCII `X-CSRF-Token` header caused an unhandled 500.**
    `hmac.compare_digest` raises `TypeError` on non-ASCII `str`, and the
    error page skipped the security headers. The CSRF middleware now
    compares bytes and returns the normal 403.
  - **Info: reverse tabnabbing from "Open qBit Web UI".** The admin
    panel's `window.open(…, '_blank')` now passes `noopener,noreferrer`,
    so the opened qBittorrent page cannot navigate the admin tab.
  - **pydantic (Moderate, CVSS 4.0 6.3, no CVE IDs assigned)** — seven
    advisories published 2026-10-29: GHSA-qpmf-fgh3-ff25 (JSON
    validation does not check extra keys against the `__pydantic_extra__`
    key type), GHSA-3r8g-cqwr-jr29 (an aliased `TypedDict` / dataclass
    field is overwritten by an unvalidated extra value), GHSA-955g-x97g-8mcp
    (quadratic time and memory in multi-host URL validation),
    GHSA-gj4f-r7mf-jjxh (unbounded exponent in `Fraction` validation), and
    three in the `pydantic.v1` namespace only (GHSA-r49w-vh47-r4hf,
    GHSA-49g6-96jj-f7r9, GHSA-jfv7-ghgv-gx4x). **None is reachable in
    qbitread**: request bodies are validated with plain `BaseModel`
    classes, with no `extra="allow"`, `TypedDict` / pydantic dataclasses,
    `MultiHostUrl` / `*Dsn` types, `Fraction` fields or `pydantic.v1`.
    pydantic is an unpinned transitive dependency (via `fastapi` and
    `pydantic-settings`), so a fresh resolve already picks 2.14.2. The
    new floor stops a stale resolver or cached build layer from
    regressing, the same reasoning as the `certifi` floor.
  - **certifi (hardening)** — `2026.10.23` also drops "emSign Root CA -
    C1" and "emSign ECC Root CA - C3", the last eMudhra emSign roots left
    in the bundle after GHSA-6q48-6c7w-9gw2. Upstream says the advisory's
    minimum fixed version is unchanged. The floor moves from
    `2026.10.19` to `2026.10.23` so qbitread never trusts an emSign root
    that certifi no longer ships.
  - **Reviewed, no change:** `fastapi` stays at 0.141.1 (0.142.0 to
    0.162.0 have no security fixes). `starlette` 1.10.0 is resolved under
    the existing `>=1.3.1` floor; its 1.8.0 to 1.10.0 releases list
    hardening fixes but no advisories. `pydantic-settings` stays at
    2.16.1, because 2.16.2 contains only bug fixes. `anyio` 4.16.0 has no
    advisories. PyJWT, bcrypt, aiosqlite, httpx and uvicorn have had no
    new releases or advisories. The pinned release-workflow actions are
    still their latest tags, except `actions/checkout`, which stays on
    v6.1.0: that release carries the v7 `pull_request_target` safety
    backport, and the workflow only runs on `release`.
  - **Reviewed, not changed (Info):** qbitread serves any `Host` header,
    and until first-run setup is finished `/api/auth/setup` is open to
    whoever reaches it first. On a LAN-only instance, DNS rebinding makes
    that reachable from a visitor's browser. README and SECURITY.md now
    say so and advise setting `ADMIN_PASSWORD`, or finishing setup, before
    exposing the port. A `Host` allowlist would need a new setting and is
    left for a separate change.
  - **Independent code review** found nothing Critical, High or Moderate.
    It confirmed that role checks, `token_version` revocation, the login
    rate limit, the CSRF exemptions (FastAPI's strict content type blocks
    cross-site form posts to login and setup), the body limit and output
    escaping (tested in headless Chromium against hostile torrent names)
    hold.
  Validated: a 26-check regression script covers revocation of the
  logged-out token on API, admin API and page routes; another session of
  the same account staying valid; rejection of tokens with a missing,
  empty or non-string `jti`; no duplicate rows and purging of expired rows;
  the CSRF 403 on a non-ASCII header; and password change still revoking
  every session. `pip-audit` reports no known vulnerabilities, and the floor is
  enforced (`pydantic==2.14.1` together with `requirements.txt` cannot be
  resolved). An 18-check smoke run covered headers, auth, CSRF, the
  64 KiB body limit, 422 validation and the browser-auth 404, plus
  `/api/torrents` and `/api/transfer` against a stub qBittorrent. The image
  was also built from the repo Dockerfile on `python:3.12-slim` and run
  with `read_only`, `cap_drop: [ALL]` and `no-new-privileges`. The apt
  build-tools step had to be skipped because the audit sandbox cannot
  reach the Debian mirror; bcrypt installs from its manylinux wheel. The
  image has a full package inventory, no `pip`, root-owned code and
  `appuser`-owned `/app/data`.

- **2026-10-28 audit — application code fixes from the manual security
  review (2 Moderate, 10 Low, plus hygiene and docs).**
  Two independent reviewers reproduced each issue against a running
  instance (headless Chromium for the frontend). Every fix is covered by a
  regression script (43 checks), the existing 25-check smoke suite, a
  browser check and a local image + compose run.
  - **Moderate: attribute injection through torrent names.** `escHtml()`
    (`app.js`, `admin.js`) went through `textContent`/`innerHTML`, which
    does not escape quotes, but its output was placed inside `title="…"`.
    A torrent name containing `"` could add attributes to the dashboard
    row, such as a full-screen `style` overlay that blocked Logout and
    Admin. CSP stopped inline handlers. `escHtml()` now escapes
    `& < > " '`. The torrent `state` badge, previously inserted raw, is
    escaped too.
  - **Moderate: login rate limit bypass behind a proxy.** With
    `TRUSTED_PROXIES` set, the limiter keyed on the **left-most**
    `X-Forwarded-For` entry, which the client controls (nginx's
    `$proxy_add_x_forwarded_for` appends to it), so rotating that header
    gave unlimited attempts. It now uses the right-most hop not in
    `TRUSTED_PROXIES`, ignores non-IP entries, and buckets IPv6 clients per
    /64.
  - **Low (availability): the stock `docker-compose.yml` crash-looped.**
    Compose always passes `TRUSTED_PROXIES=""`, which pydantic-settings
    tried to JSON-decode (`SettingsError`), as did the documented
    comma-separated form. Only the undocumented JSON array worked.
    `TRUSTED_PROXIES` now accepts empty, comma-separated (IPs or CIDRs) or
    a JSON array. Verified by running the stock compose file: the previous
    image restarted 8 times; the fixed one is healthy.
  - **Low: sessions survived a password reset.** JWTs carried only the
    username, so a stolen cookie kept working for up to 12 hours after an
    admin reset that password. A deleted user's token also came back to
    life if the same username was re-created, with the new account's
    role. Each user now has a random `token_version` embedded in the JWT
    (`ver`). It is checked on every request and page load, rotated on
    password change (an admin changing their own password gets a fresh
    cookie), and unique per account. A migration backfills existing users.
    **Upgrade note: sessions issued before this release are invalidated,
    so everyone signs in once.**
  - **Low: bcrypt blocked the event loop.** Password hashing and checks
    (about 300 ms each) ran on the single uvicorn worker's loop, so
    unauthenticated login attempts stalled every request. They now run in
    a worker thread: page latency during 8 concurrent bad logins dropped
    from 2.2 s to 0.02 s.
  - **Low: unbounded request bodies.** Any body size was buffered and
    parsed, including on the pre-auth, CSRF-exempt `/api/auth/setup`
    (a 400 MB request reached about 1.9 GB RSS). A new innermost
    `BodySizeLimitMiddleware` rejects bodies over 64 KiB with 413, whether
    or not they declare a `Content-Length`.
  - **Low: rate-limiter memory growth.** Keys were never evicted; empty
    and stale buckets are now dropped.
  - **Low: setup race.** Concurrent `/api/auth/setup` calls could each
    create an admin. The insert is now atomic
    (`INSERT … WHERE NOT EXISTS`): 5 concurrent requests now produce
    exactly 1 admin.
  - **Low: `QBIT_USERNAME` leaked with browser auth off.**
    `/api/qbit/connection-info` always returned it, against the
    credential-isolation rule. It is now only returned when
    `ENABLE_BROWSER_AUTH=true`.
  - **Low: ratio privilege enforced only in the UI.** `/api/torrents`
    returned `ratio` to `user`-role accounts; it is now withheld (`null`)
    server-side for that role.
  - **Low: placeholder secrets accepted.** The documented
    `SECRET_KEY=change-me-…` placeholder (a public key, letting anyone
    forge admin JWTs) is now refused at startup, and a short `SECRET_KEY`
    logs a warning. **Upgrade note: a deployment that uncommented that
    placeholder will not start until it is removed or replaced.**
    Creating the admin with the `ADMIN_PASSWORD=CHANGE_ME…` placeholder is
    refused, and an existing admin still on it gets a startup warning. The
    placeholders are gone from `docker-compose.hardcoded.yml`.
  - **Low: container hardening.** Application code in the image is now
    root-owned, with only `/app/data` writable by `appuser`, so a
    file-write bug can no longer rewrite the app. Both compose files now
    run with `read_only: true` (`tmpfs` for `/tmp`), `cap_drop: [ALL]` and
    `no-new-privileges`. Verified: login works, effective capabilities are
    0, `NoNewPrivs` is 1, and the root filesystem rejects writes.
  - **CSP** gains `base-uri 'none'`, `object-src 'none'` and an
    always-present `form-action 'self'`. With the unescaped `state`, a
    `<base>` tag had been able to redirect relative navigations off-site.
  - **Info:** passwords over bcrypt's 72-byte limit caused unhandled 500s
    on login, setup and password changes. They are now a normal mismatch
    on login and a 422 policy error elsewhere. The dashboard backoff no
    longer polls *faster* than a configured refresh rate above 60 s.
  - **Hygiene and docs.** `.gitignore` / `.dockerignore` now cover
    `.secret_key` and `.env.*` variants (`.env.example` stays tracked).
    Docs are corrected to match the code:
    - the `TRUSTED_PROXIES` format and how `X-Forwarded-For` is used;
    - the nginx example's upstream port (8112);
    - the qualified credential-isolation claim;
    - the IP-ban behaviour (probed every 60 s for up to 15 minutes);
    - dev-run instructions (`DATABASE_PATH`, a policy-compliant example
      password);
    - CLAUDE.md's CSP, middleware order, session and Docker notes.

- **2026-10-28 security audit (follow-up to the certifi patch) — Dockerfile
  build-integrity fixes, release-workflow action pins refreshed
  (`docker/build-push-action` v7.4.0), `pydantic-settings` 2.15.0 →
  2.16.1, advisory comments refreshed.**
  Remaining Low / Info items from the scheduled audit, fixed after the
  Critical certifi floor (GHSA-6q48-6c7w-9gw2) shipped on its own.
  - **Dockerfile (Low) — three latent defects in the venv-slimming
    step, found by building the image.** (1) It deleted every
    `*.dist-info/`, so the shipped image carried **no Python package
    inventory** — Trivy / Grype / pip-audit saw 0 packages, which is how
    the vulnerable `certifi 2026.7.22` in v1.7.4 went unflagged. (2)
    Because that deletion ran first, the later `pip uninstall -y pip
    setuptools` silently found nothing to remove, so `pip` stayed in
    `/venv` — together with its vendored CA bundle, which still contains
    the compromised emSign ECC Root CA - G3. (3) The `…; true && …`
    chaining swallowed a failing `pip install`: an uninstallable
    requirement still produced a "successful" build (exit 0, empty venv)
    that the release workflow would have pushed. Fix: `*.dist-info/` is
    kept, each slimming step is individually error-tolerant via
    `{ … || true; }`, and `pip install` failures now fail the build.
    Verified by building both Dockerfiles locally: the image now exposes
    all 21 packages to metadata scanners, `pip` is actually removed (so
    the stale vendored bundle is gone from `/venv`), an uninstallable
    requirement fails the build (exit 1, previously 0), and the image is
    **8.5 MB smaller** (pip removed, +1.1 MB of metadata) — README image
    badge updated from 139.6 MB to an estimated 131.1 MB accordingly.
    The upstream `python:3.12-slim` base still ships its own system pip
    (also with that vendored bundle) outside `/venv`; it is not on the
    app's import path.
  - **`docker-release.yml` (Low).** `docker/build-push-action` v7.0.0 →
    v7.4.0, which stops printing build metadata via `core.info` (a
    workflow-command injection vector, upstream PR #1617; theoretical
    here — the metadata is owner-controlled and the workflow is
    release-only). The other five action pins were refreshed to the
    latest release in their current major (`checkout` v6.1.0,
    `setup-qemu` v4.4.0, `setup-buildx` v4.4.1, `login` v4.7.0,
    `metadata` v6.2.0); every SHA was verified against its upstream tag
    with `git ls-remote`, comments now name the exact version, all six
    run on Node 24, and every input/output the workflow uses exists in
    the new `action.yml`s. Hardening: `persist-credentials: false` on
    checkout (only the login step needs the token) and the image digest
    passed through `env:` instead of being interpolated into `run:`.
    `actionlint` clean.
  - **`requirements.txt`.** `pydantic-settings` 2.15.0 → 2.16.1, whose
    `python-dotenv>=1.2.2` floor closes the CVE-2026-28684 /
    GHSA-mf9w-mj56-hr94 range (`set_key()` / `unset_key()` symlink
    follow; Moderate 6.6; not reachable — qBitRead never writes `.env`)
    for every resolve; settings parsing verified identical across both
    versions. Advisory comments refreshed: the 2026-09 PyJWT batch now
    has CVE IDs (e.g. GHSA-ffc3-869f-jxw9 = CVE-2026-102268), five more
    PyJWT GHSAs closed by 2.14.0 / 2.15.0 are listed (incl.
    GHSA-pxh4-856f-4h89, High, added to the DB 2026-10-22), and
    Starlette GHSA-jp82-jpqv-5vv3 / CVE-2026-54282 (Low; fixed 1.3.0) is
    recorded under the existing floor. **Deliberately held:** `PyJWT
    2.15.1` (its only change re-accepts `=` padding in JWS segments,
    partly relaxing the 2.14.0 canonical-encoding hardening —
    verified: a padded copy of a valid session token is accepted by
    2.15.1 and rejected by 2.15.0) and `fastapi 0.162.0` (no security
    content across 0.142.0–0.162.0; 0.142.0+ adds a hard
    `opentelemetry-api` dependency, whose ≤ 1.45.0 releases carry
    GHSA-xcq7-p3pf-p88h / CVE-2026-114603, Moderate — to be evaluated
    on its own).
  - **Audit results.** `pip-audit` clean on the resolved tree (21
    packages; `starlette` resolves to 1.10.0); no advisory published
    since the 2026-09-28 audit affects a resolved version other than
    certifi (already patched). Not affected by the October 2026 "*2Shell"
    issues (PHP2Shell, React2Shell, Node2Shell / Python Brotli). The
    published v1.7.4 image also predates the CPython 3.12.15 / 3.12.16
    security releases (none reachable: the app uses no tarfile /
    zipfile / tempfile / urllib.request and terminates no TLS) — the
    floating `python:3.12-slim` base picks them up on the next release
    build. **A new release is needed** to ship the certifi fix, these
    image fixes and the newer CPython to GHCR. No `.gitignore` change
    needed. (Coverage note: the Dependabot / code-scanning alert APIs
    returned 403 to this run's integration, and api.osv.dev was blocked
    by the egress policy; coverage came from `pip-audit`, the PyPI
    vulnerability feed, the GitHub Advisory Database web UI, upstream
    release notes, and a local image build.)

- **2026-10-28 security patch — added a `certifi>=2026.10.19` security
  floor for GHSA-6q48-6c7w-9gw2 (Critical, CVSS 9.1).**
  Found by the scheduled 2026-10-28 audit's manual advisory sweep
  (`pip-audit` reports clean because a fresh resolve already picks the
  fixed `certifi 2026.10.23`). `certifi` — httpx's default CA bundle, an
  unpinned transitive dependency — shipped the **emSign ECC Root CA - G3**
  root in every release from `2019.03.09` up to `2026.10.18`; eight
  eMudhra intermediates under it had their private keys compromised, so
  an on-path attacker holding one can mint a certificate for any
  hostname. **Reachable in qBitRead** whenever `QBIT_HOST` is `https://`:
  `QBitClient` uses `httpx.AsyncClient` with the default `verify=True`
  (which builds its trust store from `certifi.where()`), so the TLS
  session that carries the qBittorrent login could be intercepted. The
  published **v1.7.4** image (built 2026-10-10) resolved `certifi
  2026.7.22` and is affected. Fix: an explicit `certifi>=2026.10.19`
  floor in `requirements.txt` (2026.10.18 dropped all emSign roots;
  2026.10.19 restored the unaffected ones), so no build — including a
  stale resolver or cached layer — can regress below the fixed bundle.
  The floor is also what makes a rebuild pick up the fix at all: the
  release workflow's GHCR registry build cache (`buildcache`,
  `mode=max`) keys the `pip install` layer on `requirements.txt`, so
  re-releasing an unchanged file would have re-used v1.7.4's layer and
  its vulnerable bundle.
  **Operators must pull a rebuilt image**: the fix reaches GHCR with the
  next published release. Per the standing ≥ 7.5 CVSS rule this was
  patched and merged ahead of the rest of the audit. Validated:
  fresh-venv install resolves `certifi 2026.10.23` with the emSign ECC
  G3 root absent from the bundle, pip refuses `certifi==2026.7.22`
  against the new floor (`ResolutionImpossible`), `pip-audit` clean,
  httpx TLS handshake against the new bundle succeeds, and the app boots
  with login / `/api/auth/me` / CSP / qBit-down error handling unchanged.
  Not affected by the other October 2026 "*2Shell" vulnerabilities:
  PHP2Shell (CVE-2026-109618 / CVE-2026-109619 — no PHP), React2Shell
  (CVE-2025-55182 — vanilla JS frontend, no React/RSC), and Node2Shell
  (CVE-2026-111497 — the Python side affects only the `Brotli` /
  `brotlicffi` packages, neither of which is in the resolved tree, and
  httpx Brotli decoding is therefore disabled).

- **2026-09-28 dependency audit — patched the September 2026 PyJWT advisory
  batch: bumped `PyJWT` 2.13.0 → 2.15.0; also bumped `uvicorn` 0.52.4 →
  0.54.0 (routine, non-security).**
  Scheduled routine audit. `pip-audit -r requirements.txt` (fresh resolved
  environment) reports **0 known vulnerabilities**, but the manual GitHub
  advisory sweep caught a batch of ten PyJWT security advisories published
  2026-09-08/11/23 (none carries a CVE ID yet, which is why `pip-audit` /
  the PyPA advisory DB did not flag them). Fixed in `2.14.0` / `2.15.0`:
  - **GHSA-ffc3-869f-jxw9 (Critical, CVSS 9.1; fixed 2.14.0)** — a PEM
    public key with formatting mutations (whitespace at BEGIN/END markers,
    CR-only line endings, single-line folding) slips past
    `is_pem_format()` and is accepted as an HMAC secret, enabling
    universal token forgery under mixed HS/asymmetric algorithm
    allow-lists.
  - **GHSA-p4g4-x82p-q773 (High, CVSS 7.4; fixed 2.14.0)** — DER-encoded
    public keys / certificates accepted as HMAC secrets, bypassing the
    CVE-2022-29217 key-confusion guard.
  - **GHSA-9j54-fg26-wv3r (High, CVSS 7.4; fixed 2.14.0)** — empty
    symmetric JWK (`"k": ""`) accepted for HS256 verification via PyJWK.
  - **GHSA-9v7f-9g4p-ffgj (High, CVSS 7.4; fixed 2.14.0)** — PyJWKClient
    follows HTTP redirects to untrusted JWKS endpoints.
  - **GHSA-8wjv-2p76-3863 / GHSA-42vr-xj54-vc7v (Moderate; fixed
    2.14.0 / 2.15.0)** — uncaught `RecursionError` (process-crashing DoS)
    on deeply nested token headers / payloads during pre-verification
    parsing; four further Moderates in JWK/options paths.
  **None of these is reachable in qBitRead** — `verify_jwt()` pins a
  single symmetric `HS256` algorithm with a string secret and never uses
  PEM/DER/JWK key material, `PyJWK`, or `PyJWKClient` — but the batch
  contains a Critical (CVSS 9.1 ≥ 7.5) affecting the pinned `2.13.0`, so
  the pin was raised to `2.15.0` the same run. Validated: fresh-venv
  install, app import, HS256 encode/decode round-trip, malformed-token
  handling (clean `DecodeError`), and a clean `pip-audit` re-run against
  the new pins. `uvicorn 0.54.0` (2026-09-24) adds experimental HTTP/2
  support only — no security content, no breaking changes. All other pins
  remain at their latest releases (`fastapi 0.141.1`, `httpx 0.28.1`,
  `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings 2.15.0`;
  `starlette` resolves to `1.7.0` under the unchanged `>=1.3.1` floor).
  The September 2026 `undici` batch remains Node-only — no bearing on
  this stack. No open Dependabot PRs or security issues on the
  repository; `.gitignore` and project Markdown docs reviewed, no updates
  needed. (Note: the Dependabot alerts API was not reachable from this
  run's environment; coverage came from `pip-audit` plus the GitHub
  Advisory Database web sweep and upstream release pages.)

- **2026-09-07 dependency re-audit — clean, no new advisories; all pins
  already at latest releases.**
  Scheduled routine audit. `pip-audit -r requirements.txt` (fresh resolved
  environment) reports **0 known vulnerabilities** across all resolved
  packages. Every pinned requirement is already at its latest PyPI release
  (`fastapi 0.141.1`, `uvicorn 0.52.4`, `httpx 0.28.1`, `PyJWT 2.13.0`,
  `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings 2.15.0`), and
  `starlette` resolves to `1.6.0` — still the latest release — under the
  unchanged `>=1.3.1` security floor, so no version bumps were needed this
  run. A GitHub Advisory Database / web sweep plus an upstream-release
  check (Starlette and FastAPI release pages) found no pip-ecosystem
  advisory or security release affecting the stack published since the
  2026-08-31 re-audit — the June 2026 Starlette/PyJWT advisory sets remain
  the newest relevant ones, all already closed. All eight direct
  requirements remain in active use — nothing to prune; `.gitignore` and
  project Markdown docs reviewed, no updates needed. No open pull requests
  or issues on the repository. Nothing to patch; no advisory ≥ 7.5 CVSS
  (or any severity) observed against this stack this run. (Same-run note:
  the September 2026 `undici` security batch — CVE-2026-19534, CVSS 7.5 —
  affects the Node ecosystem only and has no bearing on this Python
  stack.) (Note: the Dependabot alerts API was not reachable from this
  run's environment; coverage came from `pip-audit` — PyPI advisory DB,
  which mirrors OSV/GHSA — plus the GitHub Advisory Database web sweep
  and upstream release pages.)

- **2026-08-31 dependency re-audit — clean, no new advisories; all pins
  already at latest releases.**
  Scheduled routine audit. `pip-audit -r requirements.txt` reports
  **0 known vulnerabilities** across all resolved packages. Every pinned
  requirement is already at its latest PyPI release (`fastapi 0.141.1`,
  `uvicorn 0.52.4`, `httpx 0.28.1`, `PyJWT 2.13.0`, `bcrypt 5.0.0`,
  `aiosqlite 0.22.1`, `pydantic-settings 2.15.0`), and `starlette` resolves
  to `1.6.0` — the latest release — under the unchanged `>=1.3.1` security
  floor, so no version bumps were needed this run. A GitHub Advisory
  Database / web sweep found no pip-ecosystem advisory affecting the stack
  published since the 2026-08-24 re-audit — the Starlette "BadHost" bypass
  (CVE-2026-48710) remains closed by the `>=1.3.1` floor, and the June 2026
  Starlette/PyJWT advisory sets remain the newest relevant ones, all
  already closed. All eight direct requirements remain in active use —
  nothing to prune; `.gitignore` and project Markdown docs reviewed, no
  updates needed. No open pull requests or issues on the repository.
  Nothing to patch; no advisory ≥ 7.5 CVSS (or any severity) observed
  against this stack this run. (Note: the Dependabot alerts API was not
  reachable from this run's environment; coverage came from `pip-audit` —
  PyPI advisory DB, which mirrors OSV/GHSA — plus the GitHub Advisory
  Database web sweep.)

- **2026-08-24 dependency re-audit — clean, no new advisories.**
  Scheduled routine audit. `pip-audit -r requirements.txt` against a fresh venv
  reports **0 known vulnerabilities** across all resolved packages — both on
  the incoming pins and again after the `uvicorn 0.52.4` refresh below.
  `starlette` continues to resolve to `1.6.0` under the unchanged `>=1.3.1`
  security floor, also audit-clean. A GitHub Advisory Database / web sweep
  found no pip-ecosystem advisory affecting the stack published since the
  2026-08-17 re-audit — coverage of the Starlette "BadHost" bypass
  (CVE-2026-48710) remains closed by the `>=1.3.1` floor, and the June 2026
  Starlette/PyJWT advisory sets remain the newest relevant ones, all already
  closed. All eight direct requirements remain in active use — nothing to
  prune; `.gitignore` reviewed, already comprehensive. No open pull requests
  or issues on the repository. Nothing to patch; no advisory ≥ 7.5 CVSS (or
  any severity) observed against this stack this run. (Note: the Dependabot
  alerts API was not reachable from this run's environment; coverage came
  from `pip-audit` — PyPI advisory DB, which mirrors OSV/GHSA — plus the
  GitHub Advisory Database web sweep.)

- **2026-08-17 dependency re-audit — clean, no new advisories.**
  Scheduled routine audit. `pip-audit -r requirements.txt` against a fresh venv
  reports **0 known vulnerabilities** across all resolved packages — both on
  the incoming pins and again after the `uvicorn 0.52.3` refresh below.
  `starlette` continues to resolve to `1.6.0` under the unchanged `>=1.3.1`
  security floor, also audit-clean. A GitHub Advisory Database / web sweep
  found no pip-ecosystem advisory affecting the stack published since the
  2026-08-10 re-audit — coverage of the Starlette "BadHost" bypass
  (CVE-2026-48710) remains closed by the `>=1.3.1` floor, and the June 2026
  Starlette/PyJWT advisory sets remain the newest relevant ones, all already
  closed. All eight direct requirements remain in active use — nothing to
  prune. No open pull requests or issues on the repository. Nothing to patch;
  no advisory ≥ 7.5 CVSS (or any severity) observed against this stack this
  run. (Note: the Dependabot alerts API was not reachable from this run's
  environment; coverage came from `pip-audit` — PyPI advisory DB, which
  mirrors OSV/GHSA — plus the GitHub Advisory Database web sweep.)

- **2026-08-10 dependency re-audit — clean, no new advisories.**
  Scheduled routine audit. `pip-audit -r requirements.txt` against a fresh venv
  reports **0 known vulnerabilities** across all resolved packages — both on
  the incoming pins and again after the `pydantic-settings 2.15.0` refresh
  below. `starlette` now resolves to `1.6.0` under the unchanged `>=1.3.1`
  security floor (previously `1.4.1`), also audit-clean. A GitHub Advisory
  Database sweep found no pip-ecosystem advisory affecting the stack published
  since the 2026-08-05 re-audit — the newest Starlette advisories remain the
  June 2026 set already closed by the `>=1.3.1` floor. All eight direct
  requirements remain in active use — nothing to prune. No open pull requests
  or issues on the repository. Nothing to patch; no advisory ≥ 7.5 CVSS (or
  any severity) observed against this stack this run. (Note: the OSV API was
  unreachable from this run's environment; coverage came from the PyPI
  advisory DB via `pip-audit` — which mirrors OSV/GHSA for PyPI — plus the
  GitHub Advisory Database web sweep.)

- **2026-08-05 dependency re-audit — clean, no new advisories.**
  Scheduled routine audit. `pip-audit -r requirements.txt` against a fresh venv
  of the pinned set reports **0 known vulnerabilities** across all resolved
  packages — both on the incoming pins and again after the framework refresh
  below. Manual cross-check via the PyPI advisory API (mirrors OSV/GHSA) of
  every direct pin (`fastapi`, `starlette` — both the `1.3.1` floor and the
  now-resolved `1.4.1`, `uvicorn`, `httpx 0.28.1`, `PyJWT 2.13.0`,
  `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings 2.14.2`) plus notable
  transitives (`pydantic`, `anyio`) returned 0 advisories. A web sweep for
  advisories published since the 2026-07-27 re-audit found nothing new
  affecting the stack — coverage of the Starlette "BadHost" bypass
  (CVE-2026-48710) remains closed by the `>=1.3.1` floor. Reviewed declared vs
  imported dependencies: all eight requirements are in active use, nothing to
  prune. No open Dependabot alerts, security PRs, or issues on the repository.
  Nothing to patch; no advisory ≥ 7.5 (or any severity) observed this run.

- **2026-07-27 dependency re-audit — clean, no new advisories.**
  Scheduled routine audit. `pip-audit` against a fresh venv of the pinned set
  reports **0 known vulnerabilities** across all resolved packages. Manual
  cross-check via the PyPI advisory API (mirrors OSV/GHSA) of all 19 direct and
  transitive package-versions — including the new `fastapi 0.140.0` /
  `uvicorn 0.51.0` pins (see Dependencies below) — returned 0 advisories.
  A web sweep for advisories published since the 2026-07-24 re-audit found
  nothing new affecting the stack; the widely-publicised Starlette "BadHost"
  auth bypass (GHSA-86qp-5c8j-p5mr / CVE-2026-48710, fixed 1.0.1) has been
  closed here since the `>=1.3.1` floor landed on 2026-07-20. No open
  Dependabot alerts or security PRs on the repository. Nothing to patch.

- **2026-07-24 dependency re-audit — clean, no new advisories.**
  Scheduled routine audit: `pip-audit` (PyPI advisory DB, mirrors GHSA/OSV)
  against the full pinned set (`fastapi 0.136.1`, `starlette 1.3.1` — current
  resolution of the `>=1.3.1` floor, `uvicorn 0.47.0`, `httpx 0.28.1`,
  `PyJWT 2.13.0`, `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings 2.14.2`)
  returns **0 known vulnerabilities**. No advisories published since the
  2026-07-20 re-audit affect any pinned or transitive dependency. No open
  Dependabot alerts or security PRs on the repository. Nothing to patch;
  no version changes.

- **2026-07-20 dependency re-audit — 7 advisories closed (1 High/7.5, 1 High/7.4, 4 Moderate, 1 Low).**
  Scheduled routine `pip-audit` against a fresh venv of the pinned set surfaced
  **9 records / 6 distinct GHSAs** across `PyJWT 2.12.1` and `pydantic-settings
  2.14.1` (as previously recorded in the still-open #62/#63/#64/#65/#66/#67).
  Manual GHSA / NVD / OSV cross-check additionally identified **GHSA-82w8-qh3p-5jfq
  / CVE-2026-54283** (Starlette `request.form()` DoS, High, CVSS 7.5, published
  2026-06-12, fixed 1.3.1) — pip-audit missed it because the resolver already
  picked `starlette 1.3.1` under the previous `>=1.1.0` floor, but the loose
  floor left a regression window. Floor tightened to `>=1.3.1`. All fixes applied:
    - `PyJWT 2.12.1 → 2.13.0`
    - `pydantic-settings 2.14.1 → 2.14.2`
    - `starlette>=1.1.0 → starlette>=1.3.1`

  Post-bump `pip-audit -r requirements.txt` returns **0 known vulnerabilities**
  against the resolved set (`starlette 1.3.1`, `PyJWT 2.13.0`, `pydantic-settings
  2.14.2`).

  | Advisory | Package | Severity / CVSS | Fixed in | Reachable in qBitRead? |
  |---|---|---|---|---|
  | GHSA-82w8-qh3p-5jfq / CVE-2026-54283 | starlette | **High, 7.5** | 1.3.1 | **No** — no `Form()` / `request.form()` usage; all endpoints consume JSON via Pydantic. Floor bump is defence-in-depth against regression. |
  | GHSA-xgmm-8j9v-c9wx / CVE-2026-48526 | PyJWT | **High, 7.4** | 2.13.0 | **No** — `verify_jwt()` pins `algorithms=[settings.JWT_ALGORITHM]` to a single symmetric `HS256` with static `SECRET_KEY`; no asymmetric alg to pivot through. |
  | GHSA-jq35-7prp-9v3f / CVE-2026-48523 | PyJWT | Moderate, 5.4 | 2.13.0 | **No** — no `PyJWK` / `PyJWKClient` usage. |
  | GHSA-w7vc-732c-9m39 / CVE-2026-48525 | PyJWT | Moderate, 5.3 | 2.13.0 | **No** — no detached-JWS (`b64=false`) path. |
  | GHSA-993g-76c3-p5m4 / CVE-2026-48522 | PyJWT | Moderate, 4.2 | 2.13.0 | **No** — no `PyJWKClient` usage. |
  | GHSA-fhv5-28vv-h8m8 / CVE-2026-48524 | PyJWT | Low, 3.7 | 2.13.0 | **No** — no `PyJWKClient` usage. |
  | GHSA-4xgf-cpjx-pc3j | pydantic-settings | Moderate, 5.3 | 2.14.2 | **No** — `app/config.py` uses `BaseSettings` with `SettingsConfigDict(env_file=".env")`; `NestedSecretsSettingsSource` is never instantiated. |

  Reviewed every other direct dep (`fastapi 0.136.1`, `uvicorn 0.47.0`,
  `httpx 0.28.1`, `bcrypt 5.0.0`, `aiosqlite 0.22.1`) and notable transitive
  (`anyio 4.14.2`, `certifi 2026.6.17`, `h11 0.16.0`, `httpcore 1.0.9`,
  `pydantic 2.13.4`, `pydantic-core 2.46.4`, `typing-inspection 0.4.2`,
  `python-dotenv 1.2.2`, `idna 3.18`, `urllib3 2.7.0`) against GHSA / NVD /
  OSV — no additional advisories since the 2026-07-13 re-audit tracked by #67.

  Highest CVSS in this batch is **7.5** (Starlette form DoS), which does not
  clear the routine's `>7.5` auto-merge threshold — PR left for human review.

### Dependencies
- **2026-08-24: `uvicorn 0.52.3 → 0.52.4`.** Maintenance bump to current
  stable (single bugfix release: removes a duplicate `Date` header from
  accepted WebSocket handshakes under the `websockets-sansio` implementation;
  no security content; both old and new pins audit clean). Smoke-tested on
  the bumped set: app imports and starts, `/login` serves 200,
  unauthenticated `/api/torrents` still returns 401, and the CSP /
  `X-Frame-Options: DENY` security headers are unchanged.
- **2026-08-17: `uvicorn 0.52.1 → 0.52.3`.** Maintenance bump to current
  stable (both releases only update the bundled `zttp` HTTP/1.1 parser
  dependency for parsing/performance fixes; no security content; both old and
  new pins audit clean). Smoke-tested on the bumped set: app imports and
  starts, `/login` serves 200, unauthenticated `/api/torrents` still returns
  401, and the CSP / `X-Frame-Options: DENY` security headers are unchanged.
- **2026-08-10: `pydantic-settings 2.14.2 → 2.15.0`.** Maintenance bump to
  current stable (feature/bugfix release — Traversable config sources,
  `case_sensitive` fixes, UTF-8 secret files; no security content; both old
  and new pins audit clean). The `2.14.2` fix for GHSA-4xgf-cpjx-pc3j remains
  covered. Smoke-tested on the bumped set: app imports and starts, `/login`
  serves 200, unauthenticated `/api/torrents` still returns 401, and the CSP /
  `X-Frame-Options: DENY` security headers are unchanged.
- **2026-08-05: routine framework refresh — `fastapi 0.140.0 → 0.141.1`,
  `uvicorn 0.51.0 → 0.52.1`.** Maintenance bumps to current stable (no security
  content in either release range; both old and new pins audit clean).
  `starlette` now resolves to `1.4.1` under the unchanged `>=1.3.1` floor
  (previously `1.3.1`), also audit-clean. Smoke-tested on the bumped set: app
  imports and starts, `/login` serves 200, unauthenticated `/api/torrents`
  still returns 401, and the CSP / `X-Frame-Options: DENY` security headers
  are unchanged.
- **2026-07-27: routine framework refresh — `fastapi 0.136.1 → 0.140.0`,
  `uvicorn 0.47.0 → 0.51.0`.** Maintenance bumps to current stable (no security
  content in either release range; both old and new versions audit clean).
  Starlette still resolves to `1.3.1` under the existing `>=1.3.1` floor.
  Smoke-tested on the bumped set: app imports and starts, `/login` serves 200,
  unauthenticated `/api/torrents` still returns 401, and the CSP /
  `X-Frame-Options` security headers are unchanged.
- **2026-07-24: `requirements.txt` deduplicated.** Successive security-audit
  merges (#65–#68) had each appended their own annotated copy of the
  `PyJWT` / `bcrypt` / `aiosqlite` pins, leaving five identical copies of each
  pin and ~80 lines of repeated advisory commentary. Collapsed to a single copy
  of each pin with one condensed security-rationale comment per package.
  **No version changes** — the resolved dependency set is identical before and
  after (verified with `pip-audit` and a pin-by-pin diff).
- Bumped `PyJWT 2.12.1 → 2.13.0` (see 2026-07-20 Security entry above).
- Bumped `pydantic-settings 2.14.1 → 2.14.2` (see 2026-07-20 Security entry above).
- Bumped `starlette` floor `>=1.1.0 → >=1.3.1` (see 2026-07-20 Security entry above).

- **2026-07-13 dependency re-audit — six advisories closed by PyJWT + pydantic-settings bumps.**
  Scheduled 2026-07-13 re-audit. `pip-audit` against a fresh venv of the pinned
  set (`fastapi 0.136.1`, `starlette>=1.1.0` → resolved `1.3.1`, `uvicorn 0.47.0`,
  `httpx 0.28.1`, `PyJWT 2.12.1`, `bcrypt 5.0.0`, `aiosqlite 0.22.1`,
  `pydantic-settings 2.14.1`) surfaced **9 vulnerability records across 2 packages**
  — corresponding to **6 distinct GHSAs** (1 High, 4 Moderate, 1 Low), matching
  the Dependabot count against `main`. All six are closed by
  `PyJWT 2.12.1 → 2.13.0` and `pydantic-settings 2.14.1 → 2.14.2`. Post-bump
  `pip-audit -r requirements.txt` reports **0 known vulnerabilities**.

  This is the same advisory set the 2026-06-15, -22, -29 and -07-06 re-audits
  surfaced (already tracked in still-open PRs #62/#63/#64/#65/#66); no new CVE
  has landed against the pinned set in the week since. Recording the 2026-07-13
  run here so the routine's designated branch carries its own audit entry.
  Highest observed CVSS is 7.4 (GHSA-xgmm-8j9v-c9wx), below the `>7.5`
  auto-merge threshold, so the PR is left for human review.

  Per-advisory reachability analysis (all six unreachable in qBitRead — bumps
  are defensive):
  - **GHSA-xgmm-8j9v-c9wx / CVE-2026-48526** (PyJWT, **High, CVSS 7.4**;
    fixed 2.13.0) — `HMACAlgorithm.prepare_key` accepted a JWK JSON document
    as a raw HMAC secret, letting a verifier configured with both symmetric
    and asymmetric algorithms be forged via algorithm confusion.
    **Not reachable:** `app/auth/security.py::verify_jwt()` pins
    `algorithms=[settings.JWT_ALGORITHM]` to a single symmetric `HS256` with
    a static `SECRET_KEY`; no second asymmetric alg to pivot through.
  - **GHSA-jq35-7prp-9v3f / CVE-2026-48523** (PyJWT, Moderate, CVSS 5.4;
    fixed 2.13.0) — `PyJWK` / `PyJWKClient` allow-list bypass.
    **Not reachable:** no `PyJWK` / `PyJWKClient` usage anywhere in the codebase.
  - **GHSA-w7vc-732c-9m39 / CVE-2026-48525** (PyJWT, Moderate, CVSS 5.3;
    fixed 2.13.0) — detached-JWS (`b64=false`) unauthenticated Base64URL decode
    DoS amplifier. **Not reachable:** no detached-JWS code path.
  - **GHSA-993g-76c3-p5m4 / CVE-2026-48522** (PyJWT, Moderate, CVSS 4.2;
    fixed 2.13.0) — `PyJWKClient.fetch_data` accepted non-`http(s)` URIs
    (`file://`, `ftp://`, `data:`). **Not reachable:** no `PyJWKClient` usage.
  - **GHSA-fhv5-28vv-h8m8 / CVE-2026-48524** (PyJWT, Low, CVSS 3.7;
    fixed 2.13.0) — `PyJWKClient` cache wiped on transient fetch error,
    turning a JWKS outage into app-wide auth failure. **Not reachable:**
    no `PyJWKClient` usage.
  - **GHSA-4xgf-cpjx-pc3j** (pydantic-settings, Moderate, CVSS 5.3;
    fixed 2.14.2) — `NestedSecretsSettingsSource` follows symlinks during file
    load but skips them in the `secrets_dir_max_size` check, allowing
    out-of-dir file reads via symlink and size-cap bypass (CWE-22 / CWE-59 /
    CWE-400). **Not reachable:** `app/config.py` uses `BaseSettings` with
    `SettingsConfigDict(env_file=".env")`; `NestedSecretsSettingsSource` is
    never instantiated and `secrets_nested_subdir` remains `False`.

  Cross-checked every other direct dep (`fastapi 0.136.1`, `starlette>=1.1.0`
  → `1.3.1`, `uvicorn 0.47.0`, `httpx 0.28.1`, `bcrypt 5.0.0`,
  `aiosqlite 0.22.1`) and notable transitive (`anyio 4.14.2`,
  `certifi 2026.6.17`, `h11 0.16.0`, `httpcore 1.0.9`, `pydantic 2.13.4`,
  `pydantic-core 2.46.4`, `typing-inspection 0.4.2`, `python-dotenv 1.2.2`)
  against GHSA / NVD / OSV — no new advisories in the week since the
  2026-07-06 re-audit tracked by PR #66. Starlette continues to close
  GHSA-86qp-5c8j-p5mr / CVE-2026-48710 (BadHost — Host-header
  `request.url.path` poisoning, Moderate, CVSS 6.5; fixed 1.0.1),
  GHSA-wqp7-x3pw-xc5r (StaticFiles UNC-path SSRF on Windows, High, CVSS 7.5;
  fixed 1.1.0), GHSA-x746-7m8f-x49c (HTTPEndpoint `getattr` dispatch,
  Moderate, CVSS 5.3; fixed 1.1.0), CVE-2025-62727 (FileResponse Range-header
  O(n²) DoS, High) and CVE-2025-54121 (multipart-parsing event-loop block,
  Moderate). `.gitignore` reviewed — no changes needed (already covers
  `__pycache__/`, venvs, `.env*`, `data/`, `*.db`, build/test/IDE artefacts).
  `CLAUDE.md`, `README.md`, `SECURITY.md` reviewed — no content rendered
  inaccurate by these bumps; not updated.
- **2026-07-06 dependency re-audit — 6 advisories closed.** `pip-audit`
  against a fresh venv of the pinned set (`fastapi 0.136.1`,
  `starlette>=1.1.0`, `uvicorn 0.47.0`, `httpx 0.28.1`, `PyJWT 2.12.1`,
  `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings 2.14.1`)
  surfaced **9 vulnerability records across 2 packages** corresponding to
  **6 distinct GHSAs** (1 High, 4 Moderate, 1 Low). All 6 are closed by
  a `PyJWT 2.12.1 → 2.13.0` bump plus a `pydantic-settings 2.14.1 →
  2.14.2` bump. Post-bump `pip-audit` reports **0 known vulnerabilities**
  across the resolved set. Highest CVSS is 7.4 (GHSA-xgmm-8j9v-c9wx),
  below the >7.5 auto-merge threshold — routine leaves this PR for human
  review. Per-advisory reachability:
  - **GHSA-xgmm-8j9v-c9wx / CVE-2026-48526** — HMAC algorithm confusion
    when the verifier's `algorithms=[]` mixes symmetric + asymmetric
    (High, CVSS 7.4; fixed PyJWT 2.13.0). **Not reachable here:**
    `verify_jwt()` pins `algorithms=[settings.JWT_ALGORITHM]` to a single
    symmetric `HS256` with a static `SECRET_KEY`.
  - **GHSA-jq35-7prp-9v3f / CVE-2026-48523** — PyJWK alg-mismatch
    allow-list bypass (Moderate, CVSS 5.4; fixed 2.13.0). Not reachable
    — no `PyJWK` / `PyJWKClient` usage.
  - **GHSA-w7vc-732c-9m39 / CVE-2026-48525** — detached-JWS `b64=false`
    Base64URL DoS amplifier (Moderate, CVSS 5.3; fixed 2.13.0). Not
    reachable — no detached-JWS path.
  - **GHSA-993g-76c3-p5m4 / CVE-2026-48522** — `PyJWKClient` non-http(s)
    URI SSRF (Moderate, CVSS 4.2; fixed 2.13.0). Not reachable — no
    `PyJWKClient` usage.
  - **GHSA-fhv5-28vv-h8m8 / CVE-2026-48524** — `PyJWKClient` cache wipe
    on fetch error (Low, CVSS 3.7; fixed 2.13.0). Not reachable — no
    `PyJWKClient` usage.
  - **GHSA-4xgf-cpjx-pc3j** — `pydantic-settings` `NestedSecretsSettingsSource`
    follows symlinks during file load but not during the
    `secrets_dir_max_size` check (Moderate, CVSS 5.3; fixed 2.14.2). Not
    reachable — `app/config.py` uses `BaseSettings` with `env_file=".env"`
    and never instantiates the nested-secrets source;
    `secrets_nested_subdir` stays `False`.
  Every direct dep other than PyJWT and pydantic-settings
  (`fastapi 0.136.1`, `starlette>=1.1.0`, `uvicorn 0.47.0`, `httpx 0.28.1`,
  `bcrypt 5.0.0`, `aiosqlite 0.22.1`) was cross-checked against GHSA /
  NVD / OSV since the 2026-06-08 clean entry — no new advisories.
- **2026-06-29 dependency re-audit — PyJWT + pydantic-settings bumped.**
  `pip-audit` against a fresh venv of the pinned set surfaced **9
  vulnerability records across 2 packages** (5 distinct PyJWT advisories,
  plus 1 pydantic-settings advisory). Patched by bumping `PyJWT 2.12.1 →
  2.13.0` and `pydantic-settings 2.14.1 → 2.14.2`; post-bump `pip-audit`
  reports **0 known vulnerabilities** across the resolved set. Highest
  CVSS observed was 7.4 (below the >7.5 auto-merge threshold), so the
  fix went through normal review. Per-advisory reachability:
  - **GHSA-xgmm-8j9v-c9wx / CVE-2026-48526** — JWK JSON accepted as HMAC
    secret (algorithm confusion) (High, CVSS 7.4; fixed 2.13.0).
    **Not reachable here:** `verify_jwt()` pins
    `algorithms=[settings.JWT_ALGORITHM]` and defaults to a single
    symmetric `HS256` allow-list with a shared `SECRET_KEY` — there is
    no second asymmetric algorithm in the list for the attacker to pivot
    through. Closed by the bump regardless.
  - **GHSA-jq35-7prp-9v3f / CVE-2026-48523** — algorithm allow-list
    bypass when decoding with `PyJWK` / `PyJWKClient` (Moderate, CVSS 5.4;
    fixed 2.13.0). **Not reachable here:** no `PyJWK` / `PyJWKClient`
    usage; HS256 with a static `SECRET_KEY` only.
  - **GHSA-w7vc-732c-9m39 / CVE-2026-48525** — `b64=false` detached-JWS
    Base64URL DoS amplifier (Moderate, CVSS 5.3; fixed 2.13.0).
    **Not reachable here:** no detached-JWS path.
  - **GHSA-993g-76c3-p5m4 / CVE-2026-48522** — `PyJWKClient` accepts
    non-HTTP(S) URIs (`file://`, `ftp://`, `data:`), enabling local-file
    SSRF (Moderate, CVSS 4.2; fixed 2.13.0). **Not reachable here:** no
    `PyJWKClient` usage.
  - **GHSA-fhv5-28vv-h8m8 / CVE-2026-48524** — `PyJWKClient` cache wiped
    on fetch error, turning transient JWKS-endpoint outage into
    application-wide auth failure (Low, CVSS 3.7; fixed 2.13.0).
    **Not reachable here:** no `PyJWKClient` usage.
  - **GHSA-4xgf-cpjx-pc3j** — `pydantic-settings`
    `NestedSecretsSettingsSource` follows symlinks during file load but
    not during the `secrets_dir_max_size` check, allowing read of files
    outside the configured secrets dir and bypass of the size cap
    (CWE-22 / CWE-59 / CWE-400; Moderate, CVSS 5.3; fixed 2.14.2).
    **Not reachable here:** `app/config.py` uses `BaseSettings` with
    `SettingsConfigDict(env_file=".env")`; `NestedSecretsSettingsSource`
    is never instantiated and `secrets_nested_subdir` is left at default
    `False`. Bumped defensively to clear the audit and pre-empt future
    config drift.

### Dependencies
- Bumped `PyJWT` from `2.12.1` to `2.13.0` (closes 5 advisories — see
  Security entry above).
- Bumped `pydantic-settings` from `2.14.1` to `2.14.2` (closes
  GHSA-4xgf-cpjx-pc3j — see Security entry above).

- **2026-06-22 dependency re-audit — one new advisory fixed.** `pip-audit`
  against a fresh venv of the pinned set flagged a new advisory published
  2026-06-19 affecting `pydantic-settings 2.14.1`:
  - **GHSA-4xgf-cpjx-pc3j** — `NestedSecretsSettingsSource` follows
    symlinks when loading secret files but does *not* follow them during
    the `secrets_dir_max_size` check. An attacker with write access to
    the configured `secrets_dir` could place a symlink pointing outside
    the directory and have its contents loaded as a secret while
    bypassing the size cap (Moderate, CVSS 5.3; fixed `2.14.2`).
    **Not reachable in qBitRead:** `app/config.py` uses
    `pydantic_settings.BaseSettings` with `SettingsConfigDict(env_file=".env")`
    — `NestedSecretsSettingsSource` is never instantiated and
    `secrets_nested_subdir` is left at its default `False`. Bumped
    defensively to keep the pin current and to remove the advisory from
    `pip-audit` output.

  The 2026-06-15 audit (filed in PR #62, currently open) flagged five
  `PyJWT 2.12.1 → 2.13.0` advisories (highest CVSS 7.4); this audit
  re-confirms those findings and is otherwise complementary — the
  `pydantic-settings` bump is the only delta beyond what PR #62 already
  covers. After applying the bump and reusing PR #62's `PyJWT 2.13.0`,
  `pip-audit` reports **0 known vulnerabilities** across the resolved
  set. Highest CVSS in this batch is 5.3, well under the >7.5
  auto-merge threshold, so this PR is left for human review.
- **2026-06-15 dependency re-audit — four new PyJWT advisories fixed.**
  `pip-audit` against a fresh venv of the pinned set flagged four new
  advisories that post-date the 2026-06-08 clean re-audit, all in
  `PyJWT 2.12.1` and all fixed in `2.13.0`. Bumped `PyJWT==2.12.1` →
  `PyJWT==2.13.0` in `requirements.txt`. After the bump `pip-audit`
  reports **0 known vulnerabilities** across the resolved set
  (`fastapi 0.136.1`, `starlette>=1.1.0` → resolved `1.3.1`,
  `uvicorn 0.47.0`, `httpx 0.28.1`, `PyJWT 2.13.0`, `bcrypt 5.0.0`,
  `aiosqlite 0.22.1`, `pydantic-settings 2.14.1`). Reachability against
  qBitRead and patch rationale:
  - **GHSA-xgmm-8j9v-c9wx / CVE-2026-48526** — HMAC algorithm
    confusion: verifiers accepting both symmetric and asymmetric algs
    can be coerced into using an issuer's public JWK string as the
    HMAC secret, allowing token forgery (High, CVSS 7.4; fixed 2.13.0).
    **Not reachable here:** `verify_jwt()` in `app/auth/security.py`
    pins `algorithms=[settings.JWT_ALGORITHM]` and `JWT_ALGORITHM`
    defaults to `HS256` with a single shared `SECRET_KEY`; no
    asymmetric verification path exists. Patched defensively to keep
    the floor current and pre-empt any future config drift.
  - **GHSA-w7vc-732c-9m39 / CVE-2026-48525** — detached-JWS
    Base64URL DoS amplifier: with `b64=false` (RFC 7797), PyJWT
    Base64URL-decodes the middle segment before discarding it for the
    caller-provided detached payload, letting an attacker amplify CPU
    / memory work on every verify call (Moderate, CVSS 5.3; affects
    2.8.0–2.12.1, fixed 2.13.0). **Not reachable here:** qBitRead does
    not use detached JWS or pass `detached_payload` to `jwt.decode()`.
  - **GHSA-993g-76c3-p5m4 / CVE-2026-48522** — `PyJWKClient` passes
    its `uri` straight to `urllib.request.urlopen()`, which still
    accepts `file://`, `ftp://`, and `data://` schemes, enabling SSRF
    on the local filesystem and forged-token scenarios when the JWKS
    URL is attacker-influenced (Moderate, CVSS 4.2; fixed 2.13.0).
    **Not reachable here:** qBitRead does not use `PyJWKClient` and
    has no JWKS fetch path — all verification uses the local
    `SECRET_KEY`.
  - **GHSA-fhv5-28vv-h8m8 / CVE-2026-48524** — `PyJWKClient
    .get_signing_key()` forces a fresh HTTP fetch for every unknown
    `kid`, with no rate limiting, allowing unbounded outbound traffic
    to the JWKS endpoint (Low, CVSS 3.7; fixed 2.13.0). **Not
    reachable here:** no `PyJWKClient` usage.
  Manual GHSA / NVD / OSV cross-check across every direct dep and
  notable transitive (`anyio 4.13.0`, `certifi 2026.5.20`, `h11 0.16.0`,
  `httpcore 1.0.9`, `pydantic 2.13.4`, `pydantic-core 2.46.4`,
  `typing-inspection 0.4.2`, `python-dotenv 1.2.2`) returned no other
  new advisories in the week since the 2026-06-08 entry. No GitHub
  Security advisories or Dependabot alerts open against the repo.
  Confirmed still patched: `starlette>=1.1.0` continues to close
  GHSA-86qp-5c8j-p5mr / CVE-2026-48710, GHSA-wqp7-x3pw-xc5r,
  GHSA-x746-7m8f-x49c, CVE-2025-62727 and CVE-2025-54121. PyJWT 2.13.0
  also continues to cover CVE-2026-32597 (the `crit` header
  validation High already closed in 2.12.0).
- **2026-06-01 dependency re-audit — clean.** Fresh `pip-audit` against a
  clean venv of the pinned set (`fastapi 0.136.1`, `starlette>=1.1.0`
  resolved to `1.1.0`, `uvicorn 0.47.0`, `httpx 0.28.1`, `PyJWT 2.12.1`,
  `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings 2.14.1`)
  returned **0 known vulnerabilities** at Critical/High/Moderate/Low.
  Manual GHSA / NVD cross-check across every direct and notable
  transitive dep (`anyio 4.13.0`, `certifi 2026.4.22`, `h11 0.16.0`,
  `httpcore 1.0.9`, `pydantic 2.13.4`, `pydantic-core 2.46.4`,
  `typing-inspection 0.4.2`, `python-dotenv 1.2.2`) returned no new
  advisories in the five days since the 2026-05-27 re-audit. No GitHub
  Security advisories or Dependabot alerts open against the repo.
  Confirmed still patched:
  - `starlette>=1.1.0` still closes GHSA-86qp-5c8j-p5mr / CVE-2026-48710
    (BadHost — Host-header path poisoning, Moderate),
    GHSA-wqp7-x3pw-xc5r (StaticFiles UNC-path SSRF, High) and
    GHSA-x746-7m8f-x49c (HTTPEndpoint getattr dispatch, Moderate).
  - `starlette>=1.1.0` still closes CVE-2025-62727 (FileResponse
    Range-header O(n²) DoS, High) and CVE-2025-54121 (multipart-parsing
    event-loop block, Moderate).
  - `PyJWT 2.12.1` still closes CVE-2026-32597 (`crit` header parameter
    not validated, High).
  No code or dependency-version changes required.
- **2026-06-08 dependency re-audit — clean.** `pip-audit` against a fresh
  venv of the pinned set (`fastapi 0.136.1`, `starlette>=1.1.0` → resolved
  `1.2.1`, `uvicorn 0.47.0`, `httpx 0.28.1`, `PyJWT 2.12.1`, `bcrypt 5.0.0`,
  `aiosqlite 0.22.1`, `pydantic-settings 2.14.1`) returned **0 known
  vulnerabilities** at Critical/High/Moderate/Low. Manual GHSA / NVD /
  OSV cross-check across every direct dep and notable transitive returned
  no new advisories in the week since the 2026-06-01 entry. No GitHub
  Security advisories or Dependabot alerts open against the repo. Confirmed
  still patched:
  - `starlette>=1.1.0` continues to close GHSA-86qp-5c8j-p5mr /
    CVE-2026-48710 (BadHost — Host-header `request.url.path` poisoning,
    Moderate, CVSS 6.5; fixed 1.0.1), GHSA-wqp7-x3pw-xc5r (StaticFiles
    UNC-path SSRF on Windows, High, CVSS 7.5; fixed 1.1.0),
    GHSA-x746-7m8f-x49c (HTTPEndpoint `getattr` dispatch, Moderate,
    CVSS 5.3; fixed 1.1.0), CVE-2025-62727 (FileResponse Range-header
    O(n²) DoS, High) and CVE-2025-54121 (multipart-parsing event-loop
    block, Moderate). Latest PyPI is `starlette 1.2.1` (released
    2026-05-31); the resolver already picks it under the existing floor,
    so no requirements.txt bump is required.
  - `PyJWT 2.12.1` continues to close CVE-2026-32597 (`crit` header
    parameter not validated, High, CVSS 7.5; fixed 2.12.0). `PyJWT 2.13.0`
    is available but only adds an `InsecureKeyLengthWarning` quality
    enhancement — no new CVE forces the bump.
  - `fastapi 0.136.3` is the latest PyPI release (2026-05-23) but is
    documentation-only over `0.136.1`; no new CVE forces the bump.
  No code or dependency-version changes required — pure documentation.
- **2026-05-27 dependency re-audit — three new Starlette advisories fixed.**
  `pip-audit` against a fresh venv resolved the pinned set to
  `starlette 1.1.0` (latest) and reported **0 known vulnerabilities**, but a
  manual GHSA / NVD cross-check found three advisories published 2026-05-21…23
  — *after* the 2026-05-18 audit — affecting Starlette versions the previous
  `>=0.49.1` floor still permitted. Only one (the Host-header issue) had a
  `PYSEC`/OSV record at audit time, so the automated scan alone would have
  missed the other two:
  - **GHSA-86qp-5c8j-p5mr / CVE-2026-48710** — missing `Host` header
    validation poisons `request.url.path`, bypassing path-based security
    checks (Moderate, CVSS 6.5; fixed 1.0.1). **Reachable here:** both
    `RateLimitMiddleware` (login limiter) and `CSRFMiddleware` (exempt-path
    and `/api/` enforcement) keyed their decisions off `request.url.path`.
  - **GHSA-wqp7-x3pw-xc5r** — `StaticFiles` resolves UNC paths on Windows,
    enabling SSRF / NTLM-credential theft via forced SMB auth (High, CVSS
    7.5; fixed 1.1.0). qBitRead mounts `StaticFiles`, but the official
    deployment is Linux/Docker, where UNC paths are not absolute — not
    exploitable there; the floor bump closes it for any Windows dev host.
  - **GHSA-x746-7m8f-x49c** — `HTTPEndpoint` dispatches the client method via
    `getattr`, exposing non-handler attributes (Moderate, CVSS 5.3; fixed
    1.1.0). Not applicable: qBitRead uses FastAPI function routes, no
    `HTTPEndpoint` subclasses. Closed by the upgrade regardless.
  Raised the `starlette` floor `>=0.49.1` → **`>=1.1.0`** (highest fix) to
  guarantee the patched framework, and hardened both middleware to read the
  raw ASGI `scope["path"]` instead of `request.url.path` so path-based
  security checks match the path the router actually dispatches even if a
  vulnerable Starlette is ever resolved. All other pinned deps
  (`fastapi 0.136.1`, `uvicorn 0.47.0`, `httpx 0.28.1`, `PyJWT 2.12.1`,
  `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings 2.14.1`) and
  transitives remain clean. Smoke-tested in a clean venv: imports OK,
  `pip-audit` clean, `/login` 200, CSRF still blocks a token-less `/api/`
  POST sent with a crafted `Host` header, login stays CSRF-exempt, and the
  login rate limiter still trips at the configured threshold.
- **2026-05-18 dependency re-audit.** Fourth consecutive clean run.
  `pip-audit` against a fresh venv of the (now-bumped) pinned set
  (`fastapi 0.136.1`, `starlette>=0.49.1` → resolved `1.0.0`,
  `uvicorn 0.47.0`, `httpx 0.28.1`, `PyJWT 2.12.1`, `bcrypt 5.0.0`,
  `aiosqlite 0.22.1`, `pydantic-settings 2.14.1`) returned **0 known
  vulnerabilities** at Critical/High/Moderate/Low. Manual GHSA / NVD
  cross-check across every direct and transitive dep (`anyio 4.13.0`,
  `certifi 2026.4.22`, `h11 0.16.0`, `httpcore 1.0.9`,
  `pydantic 2.13.4`, `pydantic-core 2.46.4`, `typing-inspection 0.4.2`,
  `python-dotenv 1.2.2`) returned no new advisories in the two weeks
  since the 2026-05-04 re-audit. No GitHub Security advisories or
  Dependabot alerts open against the repo. Confirmed:
  - `starlette>=0.49.1` still closes CVE-2025-62727 (FileResponse
    Range-header O(n²) DoS, High) and CVE-2025-54121 (multipart-parsing
    event-loop block on rollover-to-disk, Moderate).
  - `PyJWT 2.12.1` still closes CVE-2026-32597 (`crit` header parameter
    not validated, High).
  Only safe maintenance bumps applied — see Dependencies below.
- **2026-05-04 dependency re-audit.** Third consecutive clean run.
  Manual GHSA / NVD cross-check across every pinned dep in
  `requirements.txt` (`fastapi 0.136.0`, `starlette>=0.49.1`,
  `uvicorn 0.44.0`, `httpx 0.28.1`, `PyJWT 2.12.1`, `bcrypt 5.0.0`,
  `aiosqlite 0.22.1`, `pydantic-settings 2.13.1`) returned **0 known
  vulnerabilities** at Critical/High/Moderate/Low. No new advisories
  affecting any pinned dep have been published in the week since the
  2026-04-27 re-audit. Confirmed:
  - `starlette>=0.49.1` still closes CVE-2025-62727 (FileResponse
    Range-header O(n²) DoS, High) and CVE-2025-54121 (multipart-parsing
    event-loop block on rollover-to-disk, Moderate; fixed upstream in
    0.47.2).
  - `PyJWT 2.12.1` still closes CVE-2026-32597 (`crit` header parameter
    not validated, High; fixed upstream in 2.12.0).
  No code changes required.
- **2026-04-27 dependency re-audit.** Second consecutive clean run of
  `pip-audit` and a manual GHSA cross-check across every pinned dep in
  `requirements.txt` (`fastapi 0.136.0`, `starlette>=0.49.1`,
  `uvicorn 0.44.0`, `httpx 0.28.1`, `PyJWT 2.12.1`, `bcrypt 5.0.0`,
  `aiosqlite 0.22.1`, `pydantic-settings 2.13.1`) — **0 known
  vulnerabilities** at Critical/High/Moderate/Low. No code changes
  required. Confirmed:
  - `starlette>=0.49.1` still closes CVE-2025-62727 (FileResponse
    Range-header O(n²) DoS).
  - `PyJWT 2.12.1` includes the fix for CVE-2026-32597 (`crit` header
    parameter not validated, High, fixed upstream in 2.12.0).
- **2026-04-20 dependency re-audit.** `pip-audit` (PyPI advisory service) and
  a manual GHSA cross-check of every pinned dep in `requirements.txt`
  (`fastapi 0.136.0`, `starlette>=0.49.1`, `uvicorn 0.44.0`, `httpx 0.28.1`,
  `PyJWT 2.12.1`, `bcrypt 5.0.0`, `aiosqlite 0.22.1`, `pydantic-settings
  2.13.1`) returned **0 known vulnerabilities** at Critical/High/Moderate/Low.
  No code changes required.
- Pinned `starlette>=0.49.1` to close CVE-2025-62727 (O(n²) DoS via `Range`
  header merging in `FileResponse`). qBitRead serves HTML templates via
  `FileResponse`, so the path was reachable.
- `/api/qbit/browser-auth-creds` is now gated behind the new
  `ENABLE_BROWSER_AUTH` environment variable (default `false`). When disabled,
  the endpoint returns 404 and the admin panel hides the Browser Auth form.
  Previously, any admin session could retrieve the qBit username + password
  in plaintext JSON — this silently contradicted the project's "credentials
  never leave the server" guarantee. Operators who need the feature for
  IP-ban recovery must now opt in explicitly.
- Fail-fast if `SECRET_KEY` cannot be persisted to disk. Previously, a
  filesystem or permission error caused silent fallback to an ephemeral
  in-memory key, invalidating every existing JWT on the next container
  restart with no operator signal.
- Pinned bcrypt work factor to `rounds=12` in both `hash_password()` and the
  timing-attack dummy hash. Prevents library default drift from silently
  changing the hashing cost.
- Disabled the OpenAPI schema endpoint (`/openapi.json`). `/docs` and `/redoc`
  were already disabled, but the underlying schema — which enumerates every
  admin-only endpoint — remained publicly readable.

### Added
- `ENABLE_BROWSER_AUTH` environment variable (see README env-var table).
- Docker Compose healthcheck probing `/login` — container now reports
  `healthy` / `unhealthy` via `docker inspect`. Also added to
  `docker-compose.hardcoded.yml`.
- `SECURITY.md` — supported versions, private disclosure process, threat
  model, operational recommendations.
- `CHANGELOG.md` — this file.

### Dependencies
- **2026-07-13 security bump.** Closes six 2026-06 advisories (see Security above).
  `pip-audit -r requirements.txt` post-bump: **0 known vulnerabilities**.
  - PyJWT 2.12.1 → **2.13.0**
  - pydantic-settings 2.14.1 → **2.14.2**
- **2026-07-06 security bump.** Closes 6 GHSAs surfaced by the 2026-07-06
  re-audit (see Security above). Post-bump `pip-audit -r requirements.txt`
  reports **0 known vulnerabilities**.
  - PyJWT 2.12.1 → **2.13.0**
  - pydantic-settings 2.14.1 → **2.14.2**
- **2026-06-22 security bump.** `pydantic-settings 2.14.1` →
  **`2.14.2`** to close GHSA-4xgf-cpjx-pc3j (Moderate, CVSS 5.3 —
  `NestedSecretsSettingsSource` symlink-following / size-check bypass).
  Not reachable in qBitRead (no nested-secrets source in use) but bumped
  defensively. See Security above for the full audit note.
- **2026-05-27 security bump.** `starlette` floor `>=0.49.1` → **`>=1.1.0`**
  to close GHSA-86qp-5c8j-p5mr / CVE-2026-48710, GHSA-wqp7-x3pw-xc5r and
  GHSA-x746-7m8f-x49c (see Security above). The resolver already picked
  `starlette 1.1.0` under the old floor, so this is a guarantee — not a
  runtime change. FastAPI 0.136.1 (declares `starlette>=0.46.0`) resolves
  cleanly against the new floor. All other pins unchanged.
- **2026-05-18 dependency refresh.** Safe maintenance bumps to current
  PyPI latest. Resolver still picks `starlette 1.0.0` transitively under
  the existing `>=0.49.1` floor. Smoke test in clean venv: imports OK,
  `pip-audit` clean, uvicorn boots, JWT + CSRF cookie issuance unchanged,
  bcrypt `$2b$12$` hash prefix preserved.
  - uvicorn 0.46.0 → **0.47.0**
  - pydantic-settings 2.14.0 → **2.14.1**
  - fastapi, starlette, httpx, PyJWT, bcrypt, aiosqlite already at latest
- **2026-05-04 dependency refresh.** Bumped pinned deps to current PyPI
  latest. Resolver picks `starlette 1.0.0` transitively under the existing
  `>=0.49.1` floor (FastAPI 0.136.1 declares `starlette>=0.46.0`). Smoke
  test in clean venv: imports OK, uvicorn boots, `/login` returns 200,
  `/api/auth/login` issues JWT + CSRF cookies and emits all security
  headers, `/api/auth/me` round-trips with the cookie, `/api/torrents`
  returns the expected structured 502 when qBit is unreachable (circuit
  breaker path executes cleanly).
  - fastapi 0.136.0 → **0.136.1**
  - uvicorn 0.44.0 → **0.46.0**
  - pydantic-settings 2.13.1 → **2.14.0** (pulls in `typing-inspection>=0.4.0`)
  - starlette, httpx, PyJWT, bcrypt, aiosqlite already at latest
- fastapi 0.135.3 → **0.136.0**
- uvicorn 0.34.2 → **0.44.0**
- bcrypt 4.3.0 → **5.0.0** (API-compatible; `$2b$12$` hash prefix preserved)
- aiosqlite 0.20.0 → **0.22.1**
- pydantic-settings 2.7.1 → **2.13.1**
- httpx, PyJWT unchanged (already at latest)
- Smoke-tested: bcrypt roundtrip, JWT roundtrip, schema validation, SQLite
  roundtrip, full uvicorn boot, and endpoint/header checks all pass.

### Changed
- `app/middleware.py`: `RateLimitMiddleware` and `CSRFMiddleware` now read the
  raw ASGI `scope["path"]` rather than `request.url.path` for their
  security-relevant path checks, matching the path the router dispatches and
  removing any dependence on Host-header parsing (defense-in-depth for
  CVE-2026-48710).
- `CLAUDE.md`: Security Headers section now documents the actual CSP emitted
  by `app/middleware.py` (including `frame-ancestors 'none'` and the
  dynamically-added `form-action` / `frame-src` for `QBIT_BROWSER_HOST`), plus
  `X-XSS-Protection: 0` and the `Strict-Transport-Security` header that is
  only emitted when `SECURE_COOKIES=true`.
- `README.md`: credential-isolation bullet now notes the opt-in
  `ENABLE_BROWSER_AUTH` exception; IP-ban troubleshooting references the flag.
- `app/qbit/router.py`: the log line emitted when an admin retrieves
  browser-auth creds no longer includes the admin's username.
