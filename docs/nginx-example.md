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

Adjust the upstream port in `nauthd.conf` to match nauthd's `server.listen`.

## What the nginx example does

- Uses an `upstream nauthd` block and `http2 on;` in the protected server, with
  `proxy_http_version 2;` on the auth location so nginx talks h2c to nauthd.
- Calls `location = /_nauthd_auth` internally, disables the request body
  (`proxy_pass_request_body off;` and empty `Content-Length`), and forwards the
  Client identity explicitly:
  - `Nauthd-Real-IP $remote_addr`
  - `Nauthd-User-Agent $http_user_agent`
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
  and logs it with the `nauthd` `log_format`:
  `'$remote_addr "$request" $status reason="$nauthd_reject_reason"'`.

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

## Runtime verification

Verified as a non-root user with nginx/1.30.8 using a temporary nginx prefix,
temporary configs/logs, and unprivileged ports:

- nginx HTTP listener: `127.0.0.1:18080`
- nauthd test listener: `127.0.0.1:18081`
- backend test listener: `127.0.0.1:18082`

The test nauthd config contained inline Rules denying CIDR `127.0.0.2/32`
(`cidr-block`) and exact User-Agent `BadBot/1.0` (`ua-block`).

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
