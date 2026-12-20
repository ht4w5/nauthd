# 03: Auth request metrics and invalid Client identity diagnostics

**What to build:** The admin `/metrics` endpoint reports auth request throughput and latency so operators can calculate request rates, allow/deny splits, and average auth-handler latency. Malformed or missing Client identity requests remain allowed but are counted separately as `invalid_identity` and logged with a diagnostic category only.

**Blocked by:** 01 - Optional admin diagnostics listener with Prometheus metrics endpoint.

**Status:** done

- [x] `nauthd_auth_requests_total{outcome="allow|deny|invalid_identity"}` increments for every auth request, with malformed/missing/multiple/zone `Nauthd-Real-IP` values counted as `invalid_identity`.
- [x] Invalid Client identity requests still receive the existing allow response (status, no Reject reason header, no body), so auth behavior is unchanged.
- [x] `nauthd_auth_request_duration_seconds` is an unlabeled classical Prometheus histogram with fine-grained buckets spanning roughly `0.0001` to `2` seconds and observes every auth request from handler entry through response status, including invalid-identity requests.
- [x] Labels are limited to the fixed outcome values; no Client identity, Reject reason, request path, or error text appears as a label, and PromQL `rate` plus `_sum`/`_count` give throughput and average latency.
- [x] Invalid Client identity requests log a `warn` with a reason category only (such as missing, multiple, malformed, or zone, without raw values) while still allowing the request; normal per-request Decisions are never logged.
- [x] Assembled application HTTP tests scrape `/metrics` and verify values/histogram counts after allow, deny, and invalid-identity requests plus metadata; log behavior tests verify category-only warnings and absence of normal Decision logs; concurrency/race coverage passes.

## Comments

Implemented on integration branch `feat/nauthd-observability` (commit `40919c1`, merged in `9f5b5e7`). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`, and `make build`; code review fixes applied in `d16740b` (merged `d1dc988`). Ticket closed.
