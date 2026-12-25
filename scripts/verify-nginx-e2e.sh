#!/usr/bin/env bash
# End-to-end check of the example nginx configuration against the installed
# nginx and a local nauthd instance, run twice: once over TCP and once over a
# Unix socket in the temporary directory. Runs entirely as a non-root user
# using a temporary nginx prefix, temporary logs/configs, and ports
# 18080/18081/18082 (override with NAUTHD_E2E_*_PORT environment variables).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NGINX="${NGINX:-/usr/sbin/nginx}"
NGINX_HTTP_PORT="${NAUTHD_E2E_HTTP_PORT:-18080}"
NAUTHD_PORT="${NAUTHD_E2E_NAUTHD_PORT:-18081}"
BACKEND_PORT="${NAUTHD_E2E_BACKEND_PORT:-18082}"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/nauthd-nginx-e2e.XXXXXX")"
export TMP
export NGINX_HTTP_PORT NAUTHD_PORT BACKEND_PORT

pids=()
stop_nginx() {
    local pidfile="$TMP/prefix/nginx.pid"
    if [ -f "$pidfile" ]; then
        local pid
        pid="$(cat "$pidfile" 2>/dev/null || true)"
        "$NGINX" -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -s quit >/dev/null 2>&1 || true
        if [ -n "$pid" ]; then
            for _ in $(seq 1 100); do
                if ! kill -0 "$pid" 2>/dev/null; then
                    return 0
                fi
                sleep 0.05
            done
            kill "$pid" >/dev/null 2>&1 || true
        fi
    fi
}
cleanup() {
    stop_nginx
    for pid in "${pids[@]:-}"; do
        if [ -n "${pid:-}" ]; then
            kill "$pid" >/dev/null 2>&1 || true
        fi
    done
    wait >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT

if [ ! -x "$NGINX" ]; then
    echo "SKIP: nginx binary not found at $NGINX" >&2
    exit 0
fi

mkdir -p "$TMP/prefix" "$TMP/nauthd" "$TMP/backend"
printf 'backend-ok\n' > "$TMP/backend/index.html"
mkdir -p "$TMP/backend/limited"
printf 'limited-ok\n' > "$TMP/backend/limited/index.html"

# Verify the shipped example itself passes nginx -t in a fresh temp prefix.
example_prefix="$TMP/example-prefix"
mkdir -p "$example_prefix"
"$NGINX" -t -p "$example_prefix" -c "$ROOT/deploy/nginx.conf.example" -e "$example_prefix/error.log" >/dev/null

cat > "$TMP/nauthd/config.yaml" <<EOF
server:
  listen: "127.0.0.1:${NAUTHD_PORT}"
  max_reject_reason_bytes: 2048
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    retries: 0
sources:
  - name: e2e-inline
    type: inline
    entries:
      - cidr: "127.0.0.2/32"
        reason: "cidr-block"
      - user_agent: "BadBot/1.0"
        reason: "ua-block"
policy:
  reason_regex: '^[a-z0-9-]+$'
  rules:
    - name: deny-policy-path
      filter: 'uri prefix "/policy-deny"'
      deny:
        reason: "dsl-blocked"
    - name: deny-query-stripped
      filter: 'uri suffix "block-query"'
      deny:
        reason: "dsl-uri-blocked"
    - name: throttle-limited
      filter: 'uri prefix "/limited/"'
      allow:
        bandwidth: 1024
EOF

cat > "$TMP/nauthd/config-unix.yaml" <<EOF
server:
  listen: "unix:${TMP}/nauthd/nauthd.sock"
  socket_mode: "0660"
  max_reject_reason_bytes: 2048
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    retries: 0
sources:
  - name: e2e-inline
    type: inline
    entries:
      - cidr: "127.0.0.2/32"
        reason: "cidr-block"
      - user_agent: "BadBot/1.0"
        reason: "ua-block"
policy:
  reason_regex: '^[a-z0-9-]+$'
  rules:
    - name: deny-policy-path
      filter: 'uri prefix "/policy-deny"'
      deny:
        reason: "dsl-blocked"
    - name: deny-query-stripped
      filter: 'uri suffix "block-query"'
      deny:
        reason: "dsl-uri-blocked"
    - name: throttle-limited
      filter: 'uri prefix "/limited/"'
      allow:
        bandwidth: 1024
EOF

# Build a temporary copy of the shipped example with unprivileged ports for
# the runtime check.
sed \
    -e "s/listen 18080;/listen ${NGINX_HTTP_PORT};/" \
    -e "s/server 127.0.0.1:8080;/server 127.0.0.1:${NAUTHD_PORT};/" \
    -e "s/server 127.0.0.1:8081;/server 127.0.0.1:${BACKEND_PORT};/" \
    "$ROOT/deploy/nginx.conf.example" > "$TMP/prefix/nginx.conf"

(cd "$ROOT" && go build -o "$TMP/nauthd-bin" ./cmd/nauthd)

python3 - "$TMP/backend" "$BACKEND_PORT" >"$TMP/backend.log" 2>&1 <<'PY' &
import functools, http.server, sys
root, port = sys.argv[1], int(sys.argv[2])
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
httpd.serve_forever()
PY
backend_pid=$!
pids+=("$backend_pid")
"$TMP/nauthd-bin" --config "$TMP/nauthd/config.yaml" >"$TMP/nauthd.log" 2>&1 &
tcp_nauthd_pid=$!
pids+=("$tcp_nauthd_pid")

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
wait_socket() {
    local path="$1"
    for _ in $(seq 1 100); do
        if python3 - "$path" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(0.1)
try:
    s.connect(sys.argv[1])
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
        then return 0; fi
        sleep 0.05
    done
    echo "timed out waiting for unix socket $path" >&2
    return 1
}
wait_port "$BACKEND_PORT"
wait_port "$NAUTHD_PORT"

"$NGINX" -t -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -e "$TMP/prefix/error.log" >/dev/null
"$NGINX" -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -e "$TMP/prefix/error.log"
policy_checks() {
    local pass="$1"
    local out
    out="$(curl -sS -o "$TMP/policy-deny-${pass}.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/policy-deny/x" -A 'curl-test')"
    if [ "$out" != "403" ]; then
        echo "FAIL (${pass}): policy deny expected 403, got $out" >&2
        exit 1
    fi
    if ! grep -q "GET /policy-deny/x HTTP/1.1\" 403 reason=\"dsl-blocked\"" "$TMP/prefix/access.log"; then
        echo "FAIL (${pass}): access log missing policy reject reason dsl-blocked" >&2
        cat "$TMP/prefix/access.log" >&2
        exit 1
    fi
    out="$(curl -sS -o "$TMP/policy-uri-${pass}.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/block-query?foo=bar" -A 'curl-test')"
    if [ "$out" != "403" ]; then
        echo "FAIL (${pass}): policy URI path deny expected 403, got $out" >&2
        exit 1
    fi
    if ! grep -q "GET /block-query?foo=bar HTTP/1.1\" 403 reason=\"dsl-uri-blocked\"" "$TMP/prefix/access.log"; then
        echo "FAIL (${pass}): access log missing policy URI reject reason" >&2
        cat "$TMP/prefix/access.log" >&2
        exit 1
    fi
    out="$(curl -sS -o "$TMP/policy-limit-${pass}.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/limited/" -A 'curl-test')"
    if [ "$out" != "200" ] || ! grep -q 'limited-ok' "$TMP/policy-limit-${pass}.body"; then
        echo "FAIL (${pass}): policy allow with bandwidth expected 200 + backend body, got $out" >&2
        exit 1
    fi
    if ! grep -q 'GET /limited/ HTTP/1.1" 200 reason="" bandwidth="1024"' "$TMP/prefix/access.log"; then
        echo "FAIL (${pass}): access log missing captured bandwidth header" >&2
        cat "$TMP/prefix/access.log" >&2
        exit 1
    fi
}

wait_port "$NGINX_HTTP_PORT"

allow_out="$(curl -sS -o "$TMP/allow.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" -A 'curl-test')"
if [ "$allow_out" != "200" ] || ! grep -q 'backend-ok' "$TMP/allow.body"; then
    echo "FAIL: allow expected 200 + backend body, got $allow_out" >&2
    exit 1
fi

deny_out="$(curl -sS -o "$TMP/deny.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" -A 'BadBot/1.0')"
if [ "$deny_out" != "403" ]; then
    echo "FAIL: deny expected 403, got $deny_out" >&2
    exit 1
fi
if ! grep -q 'GET / HTTP/1.1" 403 reason="ua-block"' "$TMP/prefix/access.log"; then
    echo "FAIL: access log missing logged reject reason ua-block" >&2
    cat "$TMP/prefix/access.log" >&2
    exit 1
fi

cidr_out="$(curl -sS -o "$TMP/cidr.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" --interface 127.0.0.2 -A 'curl-test')"
if [ "$cidr_out" != "403" ]; then
    echo "FAIL: CIDR deny expected 403, got $cidr_out" >&2
    exit 1
fi
if ! grep -q '^127.0.0.2 "GET / HTTP/1.1" 403 reason="cidr-block"' "$TMP/prefix/access.log"; then
    echo "FAIL: access log missing logged reject reason cidr-block" >&2
    cat "$TMP/prefix/access.log" >&2
    exit 1
fi

policy_checks tcp

# Stop nauthd; nginx must fail open to the backend even for a denied UA.
kill "$tcp_nauthd_pid" 2>/dev/null || true
wait "$tcp_nauthd_pid" 2>/dev/null || true
sleep 0.2
failopen_out="$(curl -sS -o "$TMP/failopen.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" -A 'BadBot/1.0')"
if [ "$failopen_out" != "200" ] || ! grep -q 'backend-ok' "$TMP/failopen.body"; then
    echo "FAIL: fail-open expected 200 + backend body, got $failopen_out" >&2
    exit 1
fi

echo "PASS (tcp): allow=200, deny-ua=403 reason=ua-block, deny-cidr=403 reason=cidr-block, dsl=403/200, fail-open=200"

# Second pass: same checks with nauthd on a Unix socket in the temporary
# directory and the nginx upstream rewritten to the server unix:... form.
stop_nginx
rm -f "$TMP/prefix/access.log" "$TMP/prefix/error.log"
sed \
    -e "s/listen 18080;/listen ${NGINX_HTTP_PORT};/" \
    -e "s|server 127.0.0.1:8080;|server unix:${TMP}/nauthd/nauthd.sock;|" \
    -e "s/server 127.0.0.1:8081;/server 127.0.0.1:${BACKEND_PORT};/" \
    "$ROOT/deploy/nginx.conf.example" > "$TMP/prefix/nginx.conf"

"$TMP/nauthd-bin" --config "$TMP/nauthd/config-unix.yaml" >"$TMP/nauthd-unix.log" 2>&1 &
unix_nauthd_pid=$!
pids+=("$unix_nauthd_pid")
wait_socket "$TMP/nauthd/nauthd.sock"

"$NGINX" -t -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -e "$TMP/prefix/error.log" >/dev/null
"$NGINX" -p "$TMP/prefix" -c "$TMP/prefix/nginx.conf" -e "$TMP/prefix/error.log"
wait_port "$NGINX_HTTP_PORT"

allow_out="$(curl -sS -o "$TMP/allow-unix.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" -A 'curl-test')"
if [ "$allow_out" != "200" ] || ! grep -q 'backend-ok' "$TMP/allow-unix.body"; then
    echo "FAIL (unix): allow expected 200 + backend body, got $allow_out" >&2
    exit 1
fi

deny_out="$(curl -sS -o "$TMP/deny-unix.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" -A 'BadBot/1.0')"
if [ "$deny_out" != "403" ]; then
    echo "FAIL (unix): deny expected 403, got $deny_out" >&2
    exit 1
fi
if ! grep -q 'GET / HTTP/1.1" 403 reason="ua-block"' "$TMP/prefix/access.log"; then
    echo "FAIL (unix): access log missing logged reject reason ua-block" >&2
    cat "$TMP/prefix/access.log" >&2
    exit 1
fi

cidr_out="$(curl -sS -o "$TMP/cidr-unix.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" --interface 127.0.0.2 -A 'curl-test')"
if [ "$cidr_out" != "403" ]; then
    echo "FAIL (unix): CIDR deny expected 403, got $cidr_out" >&2
    exit 1
fi
if ! grep -q '^127.0.0.2 "GET / HTTP/1.1" 403 reason="cidr-block"' "$TMP/prefix/access.log"; then
    echo "FAIL (unix): access log missing logged reject reason cidr-block" >&2
    cat "$TMP/prefix/access.log" >&2
    exit 1
fi

policy_checks unix

# Stop nauthd; nginx must fail open over the socket even for a denied UA.
kill "$unix_nauthd_pid" 2>/dev/null || true
wait "$unix_nauthd_pid" 2>/dev/null || true
sleep 0.2
failopen_out="$(curl -sS -o "$TMP/failopen-unix.body" -w '%{http_code}' "http://127.0.0.1:${NGINX_HTTP_PORT}/" -A 'BadBot/1.0')"
if [ "$failopen_out" != "200" ] || ! grep -q 'backend-ok' "$TMP/failopen-unix.body"; then
    echo "FAIL (unix): fail-open expected 200 + backend body, got $failopen_out" >&2
    exit 1
fi
if ! grep -Fq "connect() to unix:${TMP}/nauthd/nauthd.sock failed" "$TMP/prefix/error.log"; then
    echo "FAIL (unix): nginx error log missing unix socket connect failure" >&2
    cat "$TMP/prefix/error.log" >&2
    exit 1
fi
if ! grep -Fq 'subrequest: "/_nauthd_auth"' "$TMP/prefix/error.log"; then
    echo "FAIL (unix): nginx error log missing auth subrequest context" >&2
    cat "$TMP/prefix/error.log" >&2
    exit 1
fi

echo "PASS (unix): allow=200, deny-ua=403 reason=ua-block, deny-cidr=403 reason=cidr-block, dsl=403/200, fail-open=200"
