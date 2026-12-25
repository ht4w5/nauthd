# Nginx example and end-to-end verification

`deploy/nginx.conf.example` is a standalone nginx configuration that protects a
backend with nauthd via `auth_request`. `config.example.yaml` is the matching
nauthd example configuration covering inline, `simple`, and `bandage-v0` Sources,
whitelist, logging, refresh, reason handling, and TLS fields.

## Reusable include snippets

`deploy/nauthd.conf` and `deploy/nauthd_auth.conf` split the same setup into
includeable snippets:

- Include `deploy/nauthd.conf` once in `http{}` to define the `nauthd` upstream
  and `nauthd` `log_format`.
- Include `deploy/nauthd_auth.conf` in any `server{}` block to guard every
  request routed by that server block via `auth_request`, including fail-open
  handling and Reject reason capture. Set `auth_request off;` in a location that
  must bypass nauthd.

Adjust the upstream address in `nauthd.conf` to match nauthd's `server.listen`
(TCP `host:port` or `unix:/absolute/path`; see
[Unix socket transport](#unix-socket-transport)).

## What the nginx example does

- Uses an `upstream nauthd` block and `http2 on;` in the protected server, with
  `proxy_http_version 2;` on the auth location so nginx talks h2c to nauthd.
- Calls `location = /_nauthd_auth` internally, disables the request body
  (`proxy_pass_request_body off;` and empty `Content-Length`), and forwards the
  request inputs explicitly:
  - `Nauthd-Real-IP $remote_addr`
  - `Nauthd-User-Agent $http_user_agent`
  - `Nauthd-URI $nauthd_uri` (path only, no query string; captured from the
    parent request's `$uri` with `set $nauthd_uri $uri;` before `auth_request`,
    because inside the auth subrequest `$uri` is `/_nauthd_auth`)
- Uses short auth timeouts (`proxy_connect_timeout 1s;`,
  `proxy_read_timeout 2s;`) and `proxy_buffer_size 8k;`, leaving headroom for the
  default 2048-byte Reject reason cap. `server.max_reject_reason_bytes` must be
  at least 256 bytes (the maximum valid Reason size), so the first whole Reason
  always fits within the configured cap.
- Handles auth failures fail-open with `proxy_intercept_errors on;` and
  `error_page 500 502 503 504 = @nauthd_allow;`, where `@nauthd_allow` is an
  internal location returning `200`. A 403 from nauthd is not intercepted, so it
  still denies the request.
- Captures the Reject reason from `Nauthd-Reject-Reason` with
  `auth_request_set $nauthd_reject_reason $upstream_http_nauthd_reject_reason;`
  and the optional bandwidth limit from `Nauthd-Bandwidth-Limit` with
  `auth_request_set $nauthd_bandwidth_limit $upstream_http_nauthd_bandwidth_limit;`,
  logging them with the `nauthd` `log_format`:
  `'$remote_addr "$request" $status reason="$nauthd_reject_reason" bandwidth="$nauthd_bandwidth_limit"'`.

### Policy DSL and bandwidth delegation

`Nauthd-URI` carries the parent request's normalized `$uri` (path only, no query
string) to the optional inline `policy` DSL described in
`docs/adr/0004-policy-dsl-after-deny-rules.md`. Capture it before `auth_request`
with `set $nauthd_uri $uri;` because nginx resets `$uri` to `/_nauthd_auth`
inside the auth subrequest; forwarding `$request_uri` directly would leak the
query string, and forwarding `$uri` inside the subrequest would send the auth
location path. Verified with nginx 1.30.8: plain `$uri` in the auth location
sent `/_nauthd_auth`, while `set $nauthd_uri $uri` in the parent location
forwarded `/foo` for a `/foo?foo=bar` request.
The Policy runs only after the Whitelist and deny Rules did not decide the
request; its deny response uses the same `Nauthd-Reject-Reason` header.

An `allow` policy action may set `bandwidth` in bytes per second. nauthd returns
it as `Nauthd-Bandwidth-Limit` only on allowed responses. The snippets capture it
with `auth_request_set $nauthd_bandwidth_limit $upstream_http_nauthd_bandwidth_limit;`
and apply `limit_rate $nauthd_limit_rate;` to the protected location. The
`map` in `deploy/nauthd.conf` converts an absent header (`""`) to `0`, nginx's
unlimited rate:

```nginx
map $nauthd_bandwidth_limit $nauthd_limit_rate {
    ""      0;
    default $nauthd_bandwidth_limit;
}
```

Using `limit_rate` with the captured variable requires the `auth_request_set`
in the same server/location scope and the `map` in `http{}`. Without this nginx
wiring the header is still returned by nauthd but has no effect.

### Log format runtime finding

Using `$upstream_http_nauthd_reject_reason` directly in the parent request's
`log_format` logged `-` on denied requests: nginx does not expose the auth
subrequest's upstream header variable in the parent request access log.
Capturing it with `auth_request_set` in the protected location (and logging the
captured `$nauthd_reject_reason`) records the Reject reason correctly. The
example uses that form.

### Fail-open runtime finding

`proxy_intercept_errors on; error_page 500 502 503 504 = @nauthd_allow;` on the
internal auth location behaves as intended on nginx/1.30.8: when nauthd is
stopped, the auth subrequest's upstream connection failure becomes a 502, is
internally redirected to `@nauthd_allow` returning 200, and `auth_request`
allows the request to reach the backend. No fallback adjustment was needed.

The nginx debug log also confirms the upstream auth request uses HTTP/2:
`finalize proxy http2 request` appears for each auth subrequest with
`proxy_http_version 2;`.

### Unix socket runtime findings

Verified on nginx/1.30.8 with the `nauthd` upstream rewritten to
`server unix:<tempdir>/nauthd/nauthd.sock;` and the rest of the example
unchanged. The full suite behaved identically to the TCP pass: allow returned
`200` with the backend body, User-Agent and CIDR denies returned `403` with
`reason="ua-block"` and `reason="cidr-block"` in the access log.

The h2c auth subrequest worked unchanged over the Unix socket: the nginx debug
log recorded `finalize proxy http2 request` for each auth subrequest with
`proxy_http_version 2;`, as it does over TCP.

Fail-open over the socket also behaved as intended. After stopping nauthd
(which removed the socket file), the nginx error log recorded
`connect() to unix:<tempdir>/nauthd/nauthd.sock failed (2: No such file or directory)`
while connecting to upstream for `subrequest: "/_nauthd_auth"`
(`upstream: "http://unix:<tempdir>/nauthd/nauthd.sock:"`). The failure became a
502 intercepted by `error_page` to `@nauthd_allow`, so a request with the denied
User-Agent `BadBot/1.0` returned `200` with the backend body and the access log
recorded `200 reason=""`.

## Unix socket transport

nauthd's `server.listen` and optional `admin.listen` accept a Unix socket
address in addition to TCP `host:port`: `unix:` followed by an absolute path,
mirroring nginx's own upstream syntax (for example
`unix:/run/nauthd/nauthd.sock`). The `--listen` flag accepts the same form. In
config:

```yaml
server:
  listen: "unix:/run/nauthd/nauthd.sock"
  socket_mode: "0660"   # optional, default 0660
```

`socket_mode` is an optional 3-4 digit octal value (at most `0777`) for the
`server` and `admin` sections, defaulting to `0660`; setting it while that
section's listen address is TCP is a validation error. The permissions are
applied with `chmod` after bind, so the result does not depend on the process
umask. Relative paths, paths containing whitespace, and paths longer than 107
bytes are rejected during config validation. nauthd never creates the socket's
parent directory: provide it with the shared volume, systemd
`RuntimeDirectory=`, or a manual `mkdir` first. A leftover stale socket file is
unlinked and rebound on startup, a live listener on the same path makes
startup refuse, and graceful shutdown removes the socket file if it is still
the one this instance bound. `docs/adr/0003-unix-socket-listener.md` records the
lifecycle policy.

Switching nginx to the socket changes only the upstream `server` line in
`deploy/nauthd.conf`:

```nginx
upstream nauthd {
    server unix:/run/nauthd/nauthd.sock;
    keepalive 16;
}
```

`proxy_http_version 2;` (h2c), keepalive, and `deploy/nauthd_auth.conf` need no
changes. The [Unix socket runtime findings](#unix-socket-runtime-findings)
above record the e2e verification: allow, deny-by-User-Agent, and deny-by-CIDR
returned the same statuses and logged Reject reasons as the TCP pass, h2c
negotiated unchanged, and fail-open worked after nauthd was stopped.

### Two-container shared-volume recipe

When nginx and nauthd run as separate containers on one host, mount one shared
volume carrying the socket directory into both containers at the same path (for
example `/run/nauthd`) and point nginx at `unix:/run/nauthd/nauthd.sock`. The
socket directory must already exist in the volume before nauthd starts; nauthd
only creates the socket file inside it. Choose one permission recipe:

- **Matching `user:`/GID with the default `0660`**: run both containers with
  the same `user:` UID/GID and make the shared socket directory accessible to
  that identity (writable by nauthd for creating and removing the socket, and
  traversable by the nginx worker). Keep the default `socket_mode: 0660` (or set
  it explicitly); only that user/group can connect to the socket.
- **Root-owned volume with `socket_mode: 0666`**: when the containers use
  different UIDs/GIDs, set `socket_mode: 0666` on the nauthd listener and keep
  the shared volume directory owned by root, restricting which containers can
  mount or traverse it. As with the Postgres Unix socket directory pattern, the
  directory itself is the access boundary; the socket file is connectable by
  any process identity that can reach it.

## Runtime verification

Verified TCP pass as a non-root user with nginx/1.30.8 using a temporary nginx
prefix, temporary configs/logs, and unprivileged ports:

- nginx HTTP listener: `127.0.0.1:18080`
- nauthd test listener: `127.0.0.1:18081`
- backend test listener: `127.0.0.1:18082`

The test nauthd config contained inline Rules denying CIDR `127.0.0.2/32`
(`cidr-block`) and exact User-Agent `BadBot/1.0` (`ua-block`).

The results below are the TCP pass; the Unix socket pass over a
temporary-directory socket is recorded in
[Unix socket runtime findings](#unix-socket-runtime-findings) above.

Results:

1. `nginx -t` on `deploy/nginx.conf.example` in a fresh temp prefix:
   `syntax is ok`, `test is successful`.
2. Allow: `curl -A curl-test http://127.0.0.1:18080/` returned `200` with the
   backend body (`backend-ok`); access log:
   `127.0.0.1 "GET / HTTP/1.1" 200 reason=""`.
3. Deny by User-Agent: `curl -A BadBot/1.0 http://127.0.0.1:18080/` returned
   `403`; access log:
   `127.0.0.1 "GET / HTTP/1.1" 403 reason="ua-block"`.
4. Deny by CIDR: `curl --interface 127.0.0.2 -A curl-test
   http://127.0.0.1:18080/` returned `403`; access log:
   `127.0.0.2 "GET / HTTP/1.1" 403 reason="cidr-block"`.
5. Fail-open: after stopping nauthd, `curl -A BadBot/1.0
   http://127.0.0.1:18080/` returned `200` with the backend body; nginx error log
   recorded `connect() failed (111: Connection refused) while connecting to
   upstream ... subrequest: "/_nauthd_auth"`, and access log:
   `127.0.0.1 "GET / HTTP/1.1" 200 reason=""`.

### Reproducing the check

Run the automated end-to-end script (skips if nginx is not installed):

```sh
./scripts/verify-nginx-e2e.sh
```

It builds nauthd, starts a temporary backend and nauthd with inline Rules, copies
the example nginx config with unprivileged ports, validates the shipped example
with `nginx -t`, and asserts allow, deny + logged Reject reason, and fail-open
after stopping nauthd. It then repeats the suite with nauthd listening on a Unix
socket in the temporary directory and the nginx upstream rewritten to
`server unix:...;`. Ports can be overridden with `NAUTHD_E2E_HTTP_PORT`,
`NAUTHD_E2E_NAUTHD_PORT`, and `NAUTHD_E2E_BACKEND_PORT`.

The example nauthd config is also checked by `go test ./...`
(`TestDecodeExampleConfig` and `TestExampleConfigDryRunSucceeds`), and can be
validated directly with:

```sh
./bin/nauthd --config config.example.yaml --dry-run
```

`--dry-run` validates the example without reading the placeholder TLS files or
contacting the example HTTP URLs; replace those paths and URLs with real values
before running the daemon with it.
