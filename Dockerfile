# ── Stage 1: build ────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

# Build tools needed by bcrypt (C extension) and any future packages
# that require compilation. binutils provides `strip` used to shrink the
# venv's native shared-objects. All of this is discarded with the builder
# stage and never ships in the runtime image.
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    python3-dev \
    libffi-dev \
    binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN python -m venv /venv
ENV PATH="/venv/bin:$PATH"

COPY requirements.txt .
# Install deps, then aggressively slim the venv:
#   - strip debug symbols from all .so files (big wins on pydantic_core, bcrypt)
#   - delete bundled tests/, __pycache__/, type stubs
#   - drop pip + setuptools (not needed at runtime)
# *.dist-info/ is kept: it is the package inventory image scanners read, and
# `pip uninstall` needs it. Each slimming step may fail without failing the
# build, but a failed `pip install` must stop it.
RUN pip install --no-cache-dir --no-compile -r requirements.txt \
    && { find /venv -type f -name "*.so" -exec strip --strip-unneeded {} + 2>/dev/null || true; } \
    && { find /venv -type d \( -name tests -o -name test \) -prune -exec rm -rf {} + 2>/dev/null || true; } \
    && { find /venv -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true; } \
    && { find /venv -type f \( -name "*.pyi" -o -name "py.typed" \) -delete 2>/dev/null || true; } \
    && { pip uninstall -y pip setuptools 2>/dev/null || true; }

# ── Stage 2: runtime ──────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

# Apply Debian security updates published since the python:3.12-slim tag was
# last rebuilt. The tag can trail a DSA by days or weeks (OpenSSL 3.5.10,
# DSA-6682-1 of 2026-12-04, was still missing from it on 2026-12-07; glibc
# 2.41-12+deb13u6, DSA-6693-1 of 2026-12-08, on 2026-12-14).
# `upgrade` installs no new packages. The release workflow sets
# `no-cache-filters: runtime`, so a cached layer from an earlier release
# never re-ships packages that have since been patched.
# --error-on=any: a plain `apt-get update` exits 0 when an index cannot be
# fetched (e.g. a debian-security outage), which turns `upgrade` into a
# silent no-op and ships the stale packages. Fail the build instead.
RUN apt-get update --error-on=any \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r appuser && useradd -r -g appuser -d /app -s /sbin/nologin appuser

# Drop every setuid/setgid bit (su, mount, passwd, chfn, unix_chkpwd, ...).
# The app needs none of them, and glibc's AT_SECURE environment bugs (such as
# CVE-2026-136270, OUTPUT_CHARSET passed to setuid programs; CVSS 7.8) are only
# reachable through them. Compose already sets no-new-privileges; this also
# covers a plain `docker run` or an orchestrator that does not. Runs after
# `upgrade`, which can reinstall a binary with its bit set.
RUN find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && test -z "$(find / -xdev -type f -perm /6000)"

WORKDIR /app

# Copy only the compiled virtualenv — no gcc or headers in the final image
COPY --from=builder /venv /venv
ENV PATH="/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY app/ ./app/
COPY templates/ ./templates/
COPY static/ ./static/

# Only the data volume is writable by the app user; code stays root-owned.
# 0700: the DB holds bcrypt hashes and .secret_key the JWT signing key.
RUN install -d -m 0700 -o appuser -g appuser /app/data

USER appuser

EXPOSE 8000

# --no-proxy-headers: uvicorn otherwise rewrites the client address from
# X-Forwarded-For for any loopback peer, ahead of qbitread's own
# TRUSTED_PROXIES check, which lets a loopback tunnel dodge the login rate
# limit. qbitread does its own XFF handling (app/middleware.py).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-proxy-headers"]
