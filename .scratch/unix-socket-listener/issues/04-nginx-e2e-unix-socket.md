# 04: Nginx e2e suite over the Unix socket

**What to build:** The end-to-end verification script runs its full suite a second time with nauthd listening on a Unix socket in its temporary prefix and the nginx upstream rewritten to the socket: allow with the backend body, deny by User-Agent, deny by CIDR, and fail-open after stopping nauthd. The pass runs entirely as a non-root user (same-user socket, temporary directory, unprivileged nginx HTTP port), skips cleanly when nginx is absent like the TCP pass, and its runtime findings (h2c over the socket, fail-open over the socket) are recorded in the nginx example doc alongside the existing TCP findings.

**Blocked by:** 02 (the e2e exercises the auth path through nginx; the admin listener is not involved).

**Status:** done

- [x] The script's second pass starts nauthd on a Unix socket inside its temporary directory and rewrites the nginx upstream to the `server unix:...;` form, leaving the auth snippet (h2c, keepalive, fail-open error handling) untouched.
- [x] Socket readiness is awaited with a connect probe instead of a TCP-port wait for the nauthd listener.
- [x] The four runtime checks pass over the socket: allow `200` with the backend body, deny by User-Agent `403` with the Reject reason in the access log, deny by CIDR `403`, and fail-open `200` after stopping nauthd while the nginx error log records the socket connect failure.
- [x] Both passes (TCP and Unix) run in one script invocation, fully non-root, and the script still skips when the nginx binary is missing.
- [x] Runtime findings from the socket pass are recorded in the nginx example doc in the same style as the existing TCP runtime findings.

## Comments

Implemented on branch `unix/04-nginx-e2e-unix-socket` (commit `198e081`, merged into integration branch `feat/unix-socket-listener`). `wait_socket` connect-probe readiness, nginx upstream rewritten to `server unix:...;` with the auth snippet untouched; both passes green non-root on nginx/1.30.8 (allow 200, deny-ua 403 reason in access log, deny-cidr 403, fail-open 200 with socket connect failure in the nginx error log); runtime findings recorded in `docs/nginx-example.md`. Skip path and `bash -n` verified. Ticket closed.
