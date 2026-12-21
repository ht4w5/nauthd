#!/usr/bin/env bash
# Spin up a local nauthd test instance for manual testing.
#
# Starts:
#   - a mock HTTP Source serving a small "simple" payload (including one
#     malformed entry so skipped-rule metrics/logs are exercised)
#   - nauthd with inline + HTTP Sources, debug logging, and an admin listener
#   - optionally, if nginx is available, a backend and nginx configured from
#     deploy/nginx.conf.example (with the same fail-open auth_request setup)
#
# The script stays in the foreground until Ctrl-C and cleans up on exit.
# Ports default to 18080 (nginx), 18081 (nauthd), 18082 (backend), 18083
# (admin), 18084 (mock Source); override with NAUTHD_MANUAL_*_PORT.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NGINX="${NGINX:-/usr/sbin/nginx}"
NGINX_HTTP_PORT="${NAUTHD_MANUAL_NGINX_PORT:-18080}"
NAUTHD_PORT="${NAUTHD_MANUAL_NAUTHD_PORT:-18081}"
BACKEND_PORT="${NAUTHD_MANUAL_BACKEND_PORT:-18082}"
ADMIN_PORT="${NAUTHD_MANUAL_ADMIN_PORT:-18083}"
SOURCE_PORT="${NAUTHD_MANUAL_SOURCE_PORT:-18084}"
REFRESH_INTERVAL="${NAUTHD_MANUAL_REFRESH_INTERVAL:-5s}"
SOURCE_RETRIES="${NAUTHD_MANUAL_SOURCE_RETRIES:-2}"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/nauthd-manual.XXXXXX")"
pids=()
nginx_started=0

cleanup() {
    if [ "$nginx_started" = "1" ] && [ -f "$TMP/prefix/nginx.pid" ]; then
        "$NGINX" -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -s quit >/dev/null 2>&1 || true
    fi
    for pid in "${pids[@]:-}"; do
        if [ -n "${pid:-}" ]; then
            kill "$pid" >/dev/null 2>&1 || true
        fi
    done
    wait >/dev/null 2>&1 || true
    if [ "${NAUTHD_MANUAL_KEEP_TMP:-0}" = "1" ]; then
        echo "Keeping temporary directory: $TMP" >&2
    else
        rm -rf "$TMP"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_port() {
    local port="$1"
    for _ in $(seq 1 100); do
        if python3 - "$port" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.1)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
        then return 0; fi
        sleep 0.05
    done
    echo "timed out waiting for port $port" >&2
    return 1
}

mkdir -p "$TMP/nauthd" "$TMP/backend"
printf 'backend-ok\n' > "$TMP/backend/index.html"

(cd "$ROOT" && go build -o "$TMP/nauthd-bin" ./cmd/nauthd)

# Mock HTTP Source. Touch "$TMP/source-fail" to make it return 503 on the next
# fetch (exercising retries, failure metrics/logs, and last-good serving);
# remove the file to recover.
python3 - "$SOURCE_PORT" "$TMP" >"$TMP/source.log" 2>&1 <<'PY' &
import http.server, os, sys
port = int(sys.argv[1])
tmp = sys.argv[2]
payload = b'''{
  "findings": [
    {"target": "203.0.113.0/24", "reasons": ["manual-http-block"]},
    {"target": "198.51.100.77", "reasons": ["manual-http-single"]},
    {"target": "not-an-ip", "reasons": ["malformed-entry"]}
  ],
  "findings_ua": [
    {"target": "FixtureBot/2.0", "reasons": ["manual-fixture-ua"]}
  ]
}'''

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if os.path.exists(os.path.join(tmp, "source-fail")):
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        sys.stderr.write((fmt % args) + "\n")

http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
pids+=("$!")
wait_port "$SOURCE_PORT"

cat > "$TMP/nauthd/config.yaml" <<EOF
server:
  listen: "127.0.0.1:${NAUTHD_PORT}"
  max_reject_reason_bytes: 2048
admin:
  listen: "127.0.0.1:${ADMIN_PORT}"
log:
  level: debug
  output: stderr
refresh:
  interval: ${REFRESH_INTERVAL}
  http:
    timeout: 2s
    retries: ${SOURCE_RETRIES}
whitelist:
  cidrs:
    - "10.0.0.0/8"
    - "2001:db8::/32"
sources:
  - name: manual-inline
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "manual-cidr-block"
      - user_agent: "BadBot/1.0"
        reason: "manual-ua-block"
  - name: manual-http
    type: http
    format: simple
    url: "http://127.0.0.1:${SOURCE_PORT}/simple"
EOF

"$TMP/nauthd-bin" --config "$TMP/nauthd/config.yaml" >"$TMP/nauthd.log" 2>&1 &
NAUTHD_PID="$!"
pids+=("$NAUTHD_PID")

wait_port "$NAUTHD_PORT"
wait_port "$ADMIN_PORT"

if [ -x "$NGINX" ]; then
    # Start a tiny backend and a temporary nginx copy of the shipped example.
    python3 - "$TMP/backend" "$BACKEND_PORT" >"$TMP/backend.log" 2>&1 <<'PY' &
import functools, http.server, sys
root, port = sys.argv[1], int(sys.argv[2])
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
http.server.ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()
PY
    pids+=("$!")

    mkdir -p "$TMP/prefix"
    sed \
        -e "s/listen 18080;/listen ${NGINX_HTTP_PORT};/" \
        -e "s/server 127.0.0.1:8080;/server 127.0.0.1:${NAUTHD_PORT};/" \
        -e "s/server 127.0.0.1:8081;/server 127.0.0.1:${BACKEND_PORT};/" \
        "$ROOT/deploy/nginx.conf.example" > "$TMP/prefix/nginx.conf"

    "$NGINX" -t -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -e "$TMP/prefix/error.log" >/dev/null
    "$NGINX" -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -e "$TMP/prefix/error.log"
    nginx_started=1

    wait_port "$BACKEND_PORT"
    wait_port "$NGINX_HTTP_PORT"
else
    echo "Note: nginx binary not found at $NGINX; skipping nginx frontend." >&2
fi

echo
echo "nauthd manual test instance is running (Ctrl-C to stop)."
echo
echo "  auth endpoint:  http://127.0.0.1:${NAUTHD_PORT}/"
echo "  admin metrics:  http://127.0.0.1:${ADMIN_PORT}/metrics"
echo "  admin ruleset:  http://127.0.0.1:${ADMIN_PORT}/ruleset"
echo "  mock source:    http://127.0.0.1:${SOURCE_PORT}/simple"
if [ "$nginx_started" = "1" ]; then
    echo "  nginx frontend: http://127.0.0.1:${NGINX_HTTP_PORT}/"
fi
echo
echo "  logs:"
echo "    nauthd:  $TMP/nauthd.log"
echo "    source:  $TMP/source.log"
if [ "$nginx_started" = "1" ]; then
    echo "    nginx:   $TMP/prefix/access.log  $TMP/prefix/error.log"
fi
echo
echo "Example requests:"
echo "  # allow"
echo "  curl -i -H 'Nauthd-Real-IP: 198.51.100.10' -H 'Nauthd-User-Agent: curl' http://127.0.0.1:${NAUTHD_PORT}/"
echo "  # deny by merged inline+HTTP CIDR rule"
echo "  curl -i -H 'Nauthd-Real-IP: 203.0.113.42' -H 'Nauthd-User-Agent: curl' http://127.0.0.1:${NAUTHD_PORT}/"
echo "  # deny by inline User-Agent rule"
echo "  curl -i -H 'Nauthd-Real-IP: 198.51.100.10' -H 'Nauthd-User-Agent: BadBot/1.0' http://127.0.0.1:${NAUTHD_PORT}/"
echo "  # invalid identity (allows, logged at warn, counted as invalid_identity)"
echo "  curl -i http://127.0.0.1:${NAUTHD_PORT}/"
echo "  # inspect metrics and active Ruleset"
echo "  curl -sS http://127.0.0.1:${ADMIN_PORT}/metrics"
echo "  curl -sS http://127.0.0.1:${ADMIN_PORT}/ruleset"
if [ "$nginx_started" = "1" ]; then
    echo "  # through nginx (allow, deny, and nginx access log)"
    echo "  curl -i -A 'BadBot/1.0' http://127.0.0.1:${NGINX_HTTP_PORT}/"
    echo "  curl -i -A 'curl' http://127.0.0.1:${NGINX_HTTP_PORT}/"
    echo "  tail -f $TMP/prefix/access.log"
fi
echo
echo "  # follow nauthd logs"
echo "  tail -f $TMP/nauthd.log"
echo "  # simulate HTTP Source failures (retries/failed refresh/last-good serving):"
echo "  touch $TMP/source-fail   # remove it to recover"
echo

while kill -0 "$NAUTHD_PID" 2>/dev/null; do
    sleep 1
done
echo "nauthd exited unexpectedly; last log lines:" >&2
tail -n 20 "$TMP/nauthd.log" >&2 || true
exit 1
