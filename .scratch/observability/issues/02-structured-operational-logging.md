# 02: Structured operational logging for lifecycle, Refresh, and HTTP Sources

**What to build:** Operators get structured zerolog events for startup, shutdown, Refresh lifecycle, HTTP Source fetch attempts and retries, and skipped malformed Rules, with agreed levels and bounded fields. Successful Refresh moves from `debug` to `info`. An application-owned Source/Refresh observation seam is introduced so later metrics can extend the same instrumentation without domain logic depending on infrastructure. Sensitive values and normal per-request activity are excluded.

**Blocked by:** 01 - Optional admin diagnostics listener with Prometheus metrics endpoint (startup summary includes `admin.listen`).

**Status:** done

- [x] Startup logs at `info` summarize `listen`, enabled `admin.listen`, Refresh interval, Source count, Whitelist entry count, and `max_reject_reason_bytes`; shutdown logs at `info`.
- [x] Refresh start logs at `debug`; successful Refresh logs at `info` with duration, Rule count, and Source count; Refresh failure logs at `error` with duration and wrapped failing Source name.
- [x] Each HTTP Source fetch attempt logs its outcome at `debug` with Source name, attempt number, status or failure, and duration; retry scheduling logs at `warn` with Source name, attempt/max, backoff, and status/error.
- [x] Existing skipped-malformed-Rule warnings remain at `warn` with Source name and counts.
- [x] Logging never emits normal per-request Decisions, normal admin requests, raw User-Agents, or full Source URLs/userinfo/query strings; Source names and sanitized scheme+host are used where an endpoint is needed, and raw IP/header diagnostics only appear at `debug` where concretely needed.
- [x] An application-owned Source/Refresh observation seam carries attempt/retry/Refresh outcomes without domain packages depending on concrete logging or metrics transports.
- [x] Existing `log.level`, `log.output`, CLI log-format behavior, and CLI modes remain unchanged; captured-logger behavior tests verify events, levels, fields, and redaction.

## Comments

Implemented on integration branch `feat/nauthd-observability` (commit `f4859c3`, merged in `033cbbc`). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`, and `make build`; code review fixes applied in `d16740b` (merged `d1dc988`). Ticket closed.
