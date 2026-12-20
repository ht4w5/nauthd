# 04: Robust HTTP transport: retries and TLS/mTLS

**What to build:** Harden HTTP Source fetching and TLS configuration. `retries` means extra attempts after the initial one; retries apply only to transport errors, HTTP 5xx, and 429, with exponential backoff 200ms × 2^n capped at 5s and no jitter, while non-429 4xx, parse errors, and size-limit violations fail immediately. `timeout` remains per attempt including body, with global defaults under `refresh.http` and per-Source overrides for both timeout and retries; backoff constants stay fixed. Sources support optional TLS configuration for HTTPS: `ca_cert` alone enables custom-CA server verification without a client cert, `cert` and `key` must be provided together for client auth, system roots are used when `ca_cert` is omitted, `tls` with an `http://` URL is rejected, and minimum TLS version is 1.2. No auth headers are supported.

**Blocked by:** 03 (Refresh from `simple` HTTP Sources)

**Status:** done

- [x] A Source failing with transport errors, 5xx, or 429 succeeds when a later retry returns 200; the configured number of extra attempts is respected; non-429 4xx fails without retrying; parse/size failures are not retried; backoff sequence matches 200ms·2^n capped at 5s.
- [x] Global `refresh.http` timeout/retries defaults apply to Sources without overrides; per-Source values override them; timeout applies per attempt including body read.
- [x] HTTPS with custom `ca_cert` alone works against an httptest TLS server; `cert`+`key` enables mTLS; system roots are used when `ca_cert` is omitted; TLS below 1.2 is not negotiated.
- [x] `cert` without `key`, `key` without `cert`, unknown TLS fields, and `tls` on an `http://` URL fail config validation.
- [x] Retry and TLS behaviors are verified through the assembled HTTP seam against `httptest` and `httptest` TLS Sources, with no auth headers sent.

## Comments

Implemented on integration branch `feat/nauthd` (commit `43597b7`, merged via integration branch). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, and `make build`; code review fixes applied in `df9d42b`. Ticket closed.
