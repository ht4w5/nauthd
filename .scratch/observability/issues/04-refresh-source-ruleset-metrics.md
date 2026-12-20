# 04: Refresh, HTTP Source, and active Ruleset metrics

**What to build:** The admin `/metrics` endpoint reports Refresh health, active Ruleset size, and per-HTTP-Source fetch behavior. Refresh and active Ruleset metrics move consistently with successful atomic swaps, while HTTP Source attempt counters reflect every real fetch attempt and retry. Labels remain bounded and inline Sources have no meaningless fetch metrics.

**Blocked by:** 01 - Optional admin diagnostics listener with Prometheus metrics endpoint; 02 - Structured operational logging for lifecycle, Refresh, and HTTP Sources (extends the Source/Refresh observation seam).

**Status:** done

- [x] Refresh metrics expose `nauthd_refresh_total{outcome="success|failure"}`, `nauthd_refresh_duration_seconds`, `nauthd_refresh_last_success_timestamp_seconds`, and `nauthd_refresh_last_failure_timestamp_seconds` (zero until first failure).
- [x] `nauthd_rules` and `nauthd_whitelist_entries` gauges reflect the active Ruleset, including the initial inline Ruleset, and change only on a successful atomic swap so failed Refreshes cannot disagree with Decisions.
- [x] Per HTTP Source (label `source`) metrics expose `nauthd_source_fetch_attempts_total`, `nauthd_source_fetch_errors_total`, `nauthd_source_fetch_retries_total`, attempt-level `nauthd_source_fetch_duration_seconds`, `nauthd_source_last_success_timestamp_seconds`, and `nauthd_source_rules_skipped_last_refresh`.
- [x] Fetch attempt/error/retry counters and attempt-duration observations update on every actual attempt regardless of Refresh outcome; Source last-success updates when that Source loads successfully; skipped-last-refresh updates only with a successful atomic swap.
- [x] Inline Sources are reflected in Ruleset-derived metrics but do not emit HTTP fetch metrics; labels are restricted to configured Source names and fixed outcomes, with no Client identity, Reject reason, raw error text, or path.
- [x] Assembled application HTTP tests scrape `/metrics` across successful and failed Refreshes, retries/backoff, skipped entries, and concurrent swaps; persistence/race coverage passes.

## Comments

Implemented on integration branch `feat/nauthd-observability` (commit `c416f39`, merged in `117c511`; test-flake follow-up `151186f`). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`, and `make build`; code review fixes applied in `d16740b` (merged `d1dc988`). Ticket closed.
