#!/usr/bin/env bash
# Check a built image: tests/image.sh IMAGE
# Runs it as locked down as the shipped compose file does.
set -euo pipefail
image=$1
name=qbitread-check-$$
port=18112
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; docker volume rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

run() {
  docker run -d --name "$name" --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$name:/app/data" -p "127.0.0.1:$port:8000" \
    -e QBIT_HOST=https://qbit.invalid -e QBIT_PASSWORD=x -e ADMIN_PASSWORD='Im4ge-Check!' "$image" >/dev/null
  for _ in $(seq 50); do
    curl -fs -o /dev/null "http://127.0.0.1:$port/login" && return
    sleep 0.2
  done
  echo "server did not start"; docker logs "$name"; exit 1
}
login() {
  curl -fs -o /dev/null -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"Im4ge-Check!"}' "http://127.0.0.1:$port/api/auth/login"
}

run
login
docker exec "$name" /qbitread healthcheck
if docker exec "$name" /bin/sh -c true >/dev/null 2>&1; then echo "the image has a shell"; exit 1; fi
[ "$(docker inspect -f '{{.Config.User}}' "$image")" = 999:999 ]

# The data survives a new container, and the process stops on SIGTERM.
start=$(date +%s)
docker stop -t 10 "$name" >/dev/null
[ $(($(date +%s) - start)) -lt 8 ] || { echo "ignored SIGTERM"; exit 1; }
[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ]
docker rm "$name" >/dev/null
run
login
docker logs "$name" 2>&1 | grep -q "Admin user 'admin' already exists"
echo "image OK: $(docker image inspect -f '{{.Size}}' "$image") bytes"
