# 07: Nginx example and end-to-end integration check

**What to build:** Deliver runnable example artifacts and verify the full nginx integration. Provide an example nauthd config covering all supported Source types, whitelist, logging, refresh, reasons, and TLS shape, plus an nginx example with an `upstream nauthd` block, `http2 on` and `proxy_http_version 2` to the auth location, an internal auth location that proxies without request body, sets `Nauthd-Real-IP` from `$remote_addr` and `Nauthd-User-Agent` from `$http_user_agent`, uses short connect/read timeouts, sets `proxy_buffer_size 8k`, and uses `proxy_intercept_errors on` with `error_page 500 502 503 504 = @nauthd_allow` (internal allow location returning 200) for fail-open behavior. Include a `log_format` capturing the upstream reject reason header and a protected location using `auth_request`. Verify runtime behavior against the installed nginx/1.30.8: allow, deny with logged Reject reason, and fail-open allow when nauthd is stopped; adjust the fail-open mechanism if `error_page` on the internal auth subrequest does not behave as intended.

**Blocked by:** 06 (Strict config validation and operator CLI modes)

**Status:** done

- [x] Example nauthd config is valid under `--dry-run` and covers all supported Source types, whitelist, logging, refresh settings, reason handling, and TLS fields.
- [x] Example nginx config passes `nginx -t` on nginx/1.30.8 and demonstrates `auth_request` using HTTP/2 to nauthd with the required `Nauthd-Real-IP`/`Nauthd-User-Agent` headers, request body disabled, and `proxy_buffer_size 8k`.
- [x] End-to-end check shows allowed requests reach the backend, denied requests get 403 with `Nauthd-Reject-Reason` recorded via the example `log_format`, and stopping nauthd results in nginx fail-open allowing the request (or the example fallback adjusted and re-verified).
- [x] The example nginx configuration, fail-open runtime verification, and any fallback adjustment are documented in the repository.

## Comments

Implemented on integration branch `feat/nauthd` (commit `9a77df9`, merged via integration branch). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, and `make build`; code review fixes applied in `df9d42b`. Ticket closed.
