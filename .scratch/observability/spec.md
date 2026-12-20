Status: done

## Problem Statement

Operators running nauthd behind nginx currently have very little visibility into the daemon's behavior. Logging is limited to startup and shutdown, a `debug` line on successful Refresh, `error` on Refresh failure, and warnings for skipped malformed entries. There are no metrics for auth request throughput, average latency, Decision outcomes, Refresh health, or Source fetch behavior, and no way to inspect the active Ruleset without manually reconstructing it from Source payloads and config.

When a Refresh appears stale, a Source is failing or retrying, or a Decision seems wrong, operators need to diagnose the live daemon without reloading nginx, changing rule semantics, or making the auth path less available. Any diagnostics must also avoid exposing unbounded cardinals or sensitive client/source data, and must not be reachable through the nginx auth pathway by accident.

## Solution

Enhance nauthd's observability in three coordinated parts:

1. Add structured operational logging that covers startup configuration summary, Refresh outcomes and timing, Source fetch attempts and retries, malformed Client identity diagnostics, and shutdown, without logging normal per-request Decisions or sensitive raw identities and URLs.
2. Add an optional, private, unauthenticated, best-effort admin HTTP listener configured by `admin.listen`. It exposes Prometheus metrics at `GET /metrics` and a read-only JSON dump of the active Ruleset at `GET /ruleset`. The listener is disabled unless configured, failures never take down the auth listener, and operators restrict access through loopback binding or firewall rules.
3. Use `VictoriaMetrics/metrics` with a private metric set, Prometheus histograms, process/Go runtime metrics, and bounded labels to answer throughput, latency, Refresh, Source, and Ruleset health questions.

The existing nginx auth contract, Decision semantics, Refresh all-or-nothing behavior, fail-open deployment behavior, CLI modes, and logging destination/level configuration remain unchanged.

## User Stories

1. As an operator, I want to configure an optional `admin.listen` address, so that diagnostics can be enabled on a separate listener without changing the auth listener.
2. As an operator, I want omitting or leaving `admin.listen` empty to disable the admin listener by default, so that existing configs keep working with no new open port.
3. As an existing operator, I want strict config decoding and validation to continue rejecting unknown keys while accepting the new optional `admin` block, so that typos in diagnostics config fail fast.
4. As an operator, I want a non-blank `admin.listen` to be validated as a listen address, so that configuration mistakes are caught before serving.
5. As an operator, I want `GET /metrics` on the admin listener to return Prometheus text exposition, so that Prometheus can scrape nauthd with standard configuration.
6. As an operator, I want other HTTP methods on `/metrics` to return `405`, so that the metrics endpoint has an explicit read-only contract.
7. As an operator, I want unknown paths on the admin listener to return `404`, so that the listener exposes only the documented diagnostics endpoints.
8. As a security-conscious operator, I want the admin listener to have no application-level TLS or authentication and to be documented as private/loopback/firewall-only, so that access control stays with the network boundary rather than an unconfigured auth scheme.
9. As an operator, I want a bind or serve failure of the admin listener to be logged at `error` while the auth listener keeps serving, so that diagnostics cannot take down the protected auth path.
10. As an operator, I want the admin listener to shut down gracefully together with the main server when running, so that termination and restarts remain clean.
11. As an operator, I want the metrics endpoint to expose standard Go runtime and process metrics alongside nauthd metrics, so that memory, goroutine, CPU, and process health are visible.
12. As an operator, I want metric metadata (`# HELP` and `# TYPE`) exposed, so that metrics are self-describing in scrapes and dashboards.
13. As a developer, I want nauthd's metrics held in a private metric set rather than relying on unrelated package globals, so that the scrape output contains only intentional metrics and standard process/runtime metrics.
14. As an operator, I want `nauthd_auth_requests_total{outcome="allow|deny|invalid_identity"}`, so that I can calculate auth request throughput and the allow/deny split.
15. As an operator, I want malformed or missing `Nauthd-Real-IP` requests counted as `invalid_identity` rather than silently folded into `allow`, so that nginx misconfiguration or unexpected header shapes are visible.
16. As an operator, I want malformed Client identity requests to keep receiving the existing allow response, so that adding metrics does not change auth failure/open behavior.
17. As an operator, I want `nauthd_auth_request_duration_seconds` as an unlabeled histogram with fine-grained buckets from roughly `0.0001` to `2` seconds, so that I can calculate average latency and later percentiles for the auth handler.
18. As an operator, I want auth request latency measured from handler entry through response status, including invalid Client identity requests, so that latency covers the whole nauthd auth-processing path.
19. As an operator, I want throughput to be derivable with `rate(...)` and average latency from `_sum`/`_count`, so that standard PromQL works without extra instrumentation.
20. As an operator, I want `nauthd_refresh_total{outcome="success|failure"}`, so that I can count successful and failed Refreshes over time.
21. As an operator, I want `nauthd_refresh_duration_seconds` as a histogram, so that I can see how long Refreshes take and detect slowing Sources.
22. As an operator, I want `nauthd_refresh_last_success_timestamp_seconds`, so that I can alert when the active Ruleset has become stale.
23. As an operator, I want `nauthd_refresh_last_failure_timestamp_seconds`, initialized to zero until the first failure, so that I can tell when the last Refresh failed.
24. As an operator, I want `nauthd_rules` and `nauthd_whitelist_entries` gauges for the active Ruleset, so that I can see the size of the currently served Ruleset and Whitelist.
25. As an operator, I want `nauthd_rules` and `nauthd_whitelist_entries` to reflect only the active Ruleset and change only on a successful atomic swap, so that a failed Refresh cannot make metrics disagree with Decisions.
26. As an operator, I want per-HTTP-Source metrics labeled by `source`, so that I can identify which configured Source is slow, failing, retrying, or producing skipped entries.
27. As an operator, I want `nauthd_source_fetch_attempts_total{source}`, `nauthd_source_fetch_errors_total{source}`, and `nauthd_source_fetch_retries_total{source}`, so that I can distinguish repeated attempts, failed attempts, and scheduled retries.
28. As an operator, I want `nauthd_source_fetch_duration_seconds{source}` measured per actual HTTP fetch attempt, so that attempt latency is visible even when retries eventually succeed.
29. As an operator, I want `nauthd_source_last_success_timestamp_seconds{source}`, so that I can tell which Source has not loaded successfully for a long time even when the overall Refresh is failing elsewhere.
30. As an operator, I want `nauthd_source_rules_skipped_last_refresh{source}` to update with the last successful atomic swap, so that skipped-rule counts match the currently active Ruleset rather than an aborted Refresh.
31. As an operator, I want Source fetch attempt counters to update on every actual attempt regardless of Refresh outcome, so that transient failures and retries are visible while a Source is failing.
32. As an operator, I want labels restricted to configured Source names and small fixed outcome values, so that Client identity, Reject reasons, raw errors, paths, and other unbounded or sensitive values never create metric cardinality explosions.
33. As an operator, I want inline Sources reflected in Ruleset-derived metrics and warnings but not given meaningless HTTP fetch metrics, so that fetch metrics describe only Sources that actually fetch over HTTP.
34. As an operator, I want startup logs at `info` to summarize `listen`, enabled `admin.listen`, Refresh interval, Source count, Whitelist entry count, and `max_reject_reason_bytes`, so that I can confirm the effective configuration from logs.
35. As an operator, I want successful Refresh logs promoted from `debug` to `info` with duration, Rule count, and Source count, so that successful control-plane updates are visible at normal log levels.
36. As an operator, I want shutdown logged at `info`, so that restarts are visible in the daemon log.
37. As an operator, I want Refresh start logged at `debug`, so that detailed timing investigations can correlate start and completion.
38. As an operator, I want each HTTP Source fetch attempt outcome logged at `debug` with Source name, attempt number, status or failure, and duration, so that I can trace retry behavior without enabling per-request auth logging.
39. As an operator, I want retry scheduling details (Source, attempt/max, backoff, status/error) logged at `warn`, so that transient Source failures are visible without escalating to a full Refresh error.
40. As an operator, I want skipped malformed Rules to continue logging warnings with the Source name and counts, so that per-entry producer problems remain diagnosable.
41. As an operator, I want invalid Client identity requests logged at `warn` with a reason category such as missing, multiple, malformed, or zone, so that nginx header misconfiguration is visible without dumping attacker-controlled values.
42. As an operator, I want Refresh failures logged at `error` with duration and the wrapped failing Source name, so that control-plane failures identify both the cause and time spent.
43. As an operator, I want server and startup failures logged at `error`, so that listen, config, and shutdown failures remain clear.
44. As a privacy-conscious operator, I want normal per-request Decisions never logged, so that the nginx access log remains the single request log and log volume stays bounded.
45. As a privacy-conscious operator, I want normal admin requests (`/metrics` scrapes and `/ruleset` dumps) not logged per request, so that frequent scrapes do not create log noise.
46. As a privacy-conscious operator, I want raw User-Agents and full Source URLs/userinfo/query strings never logged, preferring Source names and sanitized scheme+host where an endpoint is needed, so that sensitive client and upstream details do not leak into logs.
47. As an operator, I want raw Client IP or header diagnostics only at `debug` where concretely needed, so that routine logs avoid sensitive values while deep debugging remains possible.
48. As an operator, I want existing `log.level`, `log.output`, and CLI log-format behavior preserved, so that service-manager integration does not break.
49. As an operator, I want `GET /ruleset` on the admin listener to return the active Ruleset as JSON, so that I can inspect exactly what the daemon is currently serving.
50. As an operator, I want `GET /ruleset` to return `200` with `Content-Type: application/json`, other methods to return `405`, and unknown paths to return `404`, so that the debugging API has an explicit read-only contract.
51. As an operator, I want the dump to include only canonical merged Rules with `kind`, `target`, and sorted `reasons`, plus the normalized sorted Whitelist and `max_reject_reason_bytes`, so that the response matches the domain Ruleset rather than config or per-Source inputs.
52. As an operator, I want the JSON shape to be exactly `rules` (each with `kind` of `cidr` or `user_agent`, `target`, and `reasons`), `whitelist`, and `max_reject_reason_bytes`, so that tooling can rely on stable field names.
53. As an operator, I want CIDR Rules ordered by address then prefix length and then User-Agent Rules sorted lexicographically, with sorted unique Reasons and normalized sorted Whitelist entries, so that dumps are deterministic for diffing.
54. As an operator, I want `/ruleset` to exclude per-Source provenance, raw pre-merge Rules, Refresh timestamps/generation, and config secrets, so that freshness stays in metrics/logs and the dump remains a pure Ruleset snapshot.
55. As an operator, I want each `/ruleset` request to load one atomic immutable snapshot and encode it directly to the response, so that concurrent Refreshes produce either the wholly old or wholly new Ruleset without inconsistent mixed output or an extra full-response buffer copy.
56. As an operator, I want `/ruleset` to accept no query filters or pagination, so that the debugging contract remains simple.
57. As an operator, I want the dump to reflect the initial inline Ruleset before the first HTTP Refresh completes and the last-good Ruleset after a failed Refresh, so that debugging reflects actual serving state.
58. As a security-conscious operator, I want the fact that `/ruleset` exposes raw deny targets and Reasons acknowledged and confined to the private admin listener, so that the policy is explicit and reviewable.
59. As an nginx operator, I want the auth response contract, headers, statuses, no-body behavior, HTTP/1.1, and unencrypted HTTP/2 handling unchanged, so that observability changes cannot alter protected traffic.
60. As a developer, I want observability to respect the existing domain vocabulary (`Client identity`, `Source`, `Rule`, `Reason`, `Ruleset`, `Whitelist`, `Decision`, `Reject reason`, `Refresh`) and layering, so that domain matching stays free of infrastructure logging/metrics concerns.
61. As a developer, I want the existing CLI modes (`--dry-run`, `--test-sources`, `--version`), flags, help output, exit codes, and example-config validation to keep working, so that operator automation is unaffected.
62. As a developer, I want the example config to document the optional `admin.listen` block without enabling anything unexpectedly, so that operators can discover the feature safely.
63. As a developer, I want observability behavior covered at existing application seams with race testing, so that metrics, dumps, logs, lifecycle, and concurrent Refresh safety remain reliable.

## Implementation Decisions

### Modules and layering

- **Config module**: Add an optional top-level `admin` block with a `listen` string. `admin.listen` omitted or blank disables the admin listener. When non-blank, it participates in config validation like the main listen address. Strict YAML decoding continues rejecting unknown keys. Defaults keep the admin listener disabled so existing configurations are unchanged.
- **Domain Ruleset module**: Preserve the immutable Ruleset abstraction and additive reason union semantics (ADR-0001). The Ruleset retains a canonical, deterministically ordered view of merged Rules alongside its lookup indexes so the dump can expose the exact active snapshot. It also exposes the normalized Whitelist and `max_reject_reason_bytes`. No logging or HTTP/metrics concerns enter the domain layer.
- **Auth handler / transport module**: Keep the plain HTTP auth handler focused on the nginx contract. Instrument request counting and duration around auth handling. Extend strict IP parsing to report a diagnostic category (missing, multiple, malformed, zone, and similar) without changing the existing allow/deny response behavior; malformed Client identity requests still allow, but are counted as `invalid_identity` and logged at `warn` with category only.
- **Refresh and HTTP Source modules**: Keep Refresh all-or-nothing atomic swap semantics (ADR-0002). Report Refresh outcomes/duration and attempt-level HTTP Source fetch observations through a small observer/hook owned by the application layer so domain/source logic does not depend on Prometheus or concrete HTTP handlers. Log attempt outcomes at `debug` and retry scheduling at `warn`.
- **Admin transport module**: Add a separate optional HTTP server for the admin listener serving only `GET /metrics` and `GET /ruleset`; other methods return `405`, unknown paths return `404`. It has no application authentication or TLS. It serves Prometheus text and JSON respectively, and encodes the Ruleset snapshot directly to the response. The admin server lifecycle is best-effort: bind/serve failures log at `error` and do not stop the auth listener; when active, it is gracefully shut down with the main server.
- **Metrics adapter module**: Use `VictoriaMetrics/metrics` (evaluated at v1.45.1) with a private metric `Set` rather than global registration, `ExposeMetadata(true)` for `# HELP`/`# TYPE`, classic Prometheus histograms (`le` buckets), and `WriteProcessMetrics` for `go_*` and `process_*` metrics. Tests validate scraped output and metadata. Keep labels strictly bounded to configured Source names and fixed outcome values.

### Metric catalog and semantics

- Auth:
  - `nauthd_auth_requests_total{outcome="allow|deny|invalid_identity"}`
  - `nauthd_auth_request_duration_seconds` — unlabeled classical histogram with fine-grained buckets spanning roughly `0.0001` to `2` seconds; measures handler entry through response status, including invalid Client identity requests.
- Refresh:
  - `nauthd_refresh_total{outcome="success|failure"}`
  - `nauthd_refresh_duration_seconds` — histogram.
  - `nauthd_refresh_last_success_timestamp_seconds` — gauge.
  - `nauthd_refresh_last_failure_timestamp_seconds` — gauge, zero until first failure.
- Active Ruleset:
  - `nauthd_rules` — gauge, number of merged active Rules.
  - `nauthd_whitelist_entries` — gauge, number of active Whitelist entries.
- Per HTTP Source, label `source`:
  - `nauthd_source_fetch_attempts_total`
  - `nauthd_source_fetch_errors_total`
  - `nauthd_source_fetch_retries_total`
  - `nauthd_source_fetch_duration_seconds` — histogram measured per actual HTTP fetch attempt.
  - `nauthd_source_last_success_timestamp_seconds`
  - `nauthd_source_rules_skipped_last_refresh`
- Ruleset-derived gauges and skipped counts update only on a successful atomic swap. Fetch attempt counters update on every actual attempt regardless of Refresh outcome. Inline Sources have no HTTP fetch metrics.
- No Client identity, Reject reason, raw error text, request path, or unbounded value may be used as a metric label.

### Ruleset dump contract

`GET /ruleset` returns `200` with `Content-Type: application/json` and this shape:

```json
{
  "rules": [
    {"kind": "cidr", "target": "203.0.113.0/24", "reasons": ["reason-a", "reason-b"]},
    {"kind": "user_agent", "target": "BadBot/1.0", "reasons": ["reason-c"]}
  ],
  "whitelist": ["10.0.0.0/8", "2001:db8::/32"],
  "max_reject_reason_bytes": 2048
}
```

- `kind` is `cidr` or `user_agent`.
- CIDR Rules are ordered by address then prefix length, followed by User-Agent Rules sorted lexicographically; Reasons are sorted unique; Whitelist entries are normalized and sorted.
- Only canonical merged Rules, normalized Whitelist, and the reject reason byte cap are included. No per-Source provenance, raw pre-merge Rules, Refresh timestamps/generation, or config secrets are included.
- No query filters or pagination. Each request loads one atomic immutable snapshot and encodes it directly without buffering the entire response into a second byte slice.

### Logging contract

- `info`: startup summary (`listen`, `admin.listen` when enabled, Refresh interval, Source count, Whitelist entry count, `max_reject_reason_bytes`), successful Refresh with duration/rules/sources (promoted from `debug`), shutdown.
- `debug`: Refresh start; each HTTP Source attempt outcome with `source`, attempt number, status/duration; retry scheduling details; detailed invalid-identity diagnostics.
- `warn`: skipped malformed Rules (existing), retry scheduled with `source`, attempt/max, backoff, status/error, invalid Client identity with a reason category only (no raw values).
- `error`: Refresh failure with duration and wrapped Source name, server/startup failures.
- Never log normal per-request Decisions, normal admin requests, raw User-Agents, or full Source URLs/userinfo/query strings. Prefer Source names and sanitized scheme+host where an endpoint is needed; raw Client IP/header diagnostics only at `debug` where concretely needed.
- Existing zerolog configuration (`log.level`, `log.output`, CLI log format) remains unchanged.

### Compatibility and docs

- Auth response contract, header parsing behavior, Decision semantics, Whitelist precedence, additive reason union, reject reason byte cap, Refresh all-or-nothing behavior, h2c/HTTP/1.1 support, CLI flags/modes, and fail-open nginx behavior are unchanged.
- Update the example config to document the optional `admin.listen` block without enabling it unexpectedly; example-config dry-run validation continues to pass.
- Historical plans/specs that mentioned metrics as out of scope are not rewritten; this spec defines the observability addition.

## Testing Decisions

- **Good tests**: Assert observable external behavior at existing application/HTTP/config/CLI seams, not internal helper structure. Prefer existing assembled HTTP and CLI seams over introducing new unit seams. Parse Prometheus text output and JSON response bodies as external contracts; assert log output through the existing captured-logger behavior rather than mocking log calls.
- **Primary seam — assembled application HTTP interface**: Extend the existing application test harness that runs the real daemon composition (`Run` with a real listener, currently used for HTTP/1.1/h2c, shutdown, and log-output tests) to configure an admin listener on a test-chosen address. Drive auth requests and admin requests over real HTTP. This seam covers:
  - `GET /metrics` status, content type, Prometheus text format, metadata, and expected values after allow, deny, and invalid-identity auth requests;
  - auth duration histogram counts/sums observing requests;
  - metric updates after successful and failed Refreshes, including last-success timestamp, Ruleset gauges, skipped counts, and per-Source attempt/retry/error metrics;
  - `GET /ruleset` exact JSON schema, deterministic ordering, merged Rules/Whitelist/cap, initial inline Ruleset before first Refresh, last-good Ruleset after failed Refresh, `405`/`404` behavior, and coherent old-or-new snapshots under concurrent Refresh swaps;
  - admin listener bind failure best-effort behavior: auth continues serving and an error is logged;
  - graceful shutdown of both listeners.
- **Existing assembled auth seam**: Continue using the existing httptest-based assembled auth helper for all auth Decision regression coverage, ensuring the auth response contract and existing refresh/source/transport tests remain unchanged except where wiring the observability hooks requires adaptation.
- **Logging behavior**: Use the existing captured zerolog buffer helpers to assert startup summary, Refresh success/failure levels and fields, attempt/retry logs, skipped-rule warnings, invalid-identity warnings without raw values, latency/result fields, and absence of normal per-request Decision logs and raw sensitive values.
- **Config and CLI seams**: Extend existing strict config decode/validation tests for optional `admin.listen`, disabled default, unknown keys, blank/non-blank values, and example-config decoding. Keep existing CLI tests for dry-run/example config, test-sources, version, help, and error behavior passing.
- **Race testing**: Run the full suite under `go test -race`, including concurrent auth requests during Refresh swaps while scraping metrics/dumping the Ruleset.
- **Build/verification**: Verify with formatting, focused package tests, `go test ./...`, `go test -race ./...`, and Makefile lint/build targets using the existing workflow.

## Out of Scope

- Health/readiness/liveness endpoints.
- Distributed tracing, profiling endpoints, or per-client request history/audit logs.
- TLS, authentication, authorization/roles, or rate limiting on the admin listener.
- Mutable admin APIs (forcing Refresh, reloading config, editing Rules, or changing log level).
- Per-Source provenance, raw pre-merge Rules, Refresh generation, timestamps, filtering, pagination, or compression in the Ruleset dump.
- Adding normal per-request Decision logging or raw Client identity/User-Agent logging.
- Changing the nginx auth request/response contract, header parsing semantics, Decision matching, Whitelist behavior, Reject reason merging/cap, Refresh scheduling/all-or-nothing behavior, or nginx fail-open example configuration.
- Changing existing CLI flags/modes, log destination/level config, or historical plans/specs.
- Replacing the logging library or introducing a new metrics dependency beyond the selected lightweight library.

## Further Notes

- Use canonical vocabulary from `GLOSSARY.md`: **Client identity**, **Source**, **Rule**, **Reason**, **Ruleset**, **Whitelist**, **Decision**, **Reject reason**, **Refresh**. Avoid the documented synonyms.
- Existing ADRs remain valid: ADR-0001 (additive reason union, no rule precedence) and ADR-0002 (all-or-nothing Refresh with last-good serving and fail-open at nginx). This feature does not contradict them.
- The optional, private, unauthenticated, best-effort diagnostics listener is a candidate for a future ADR because it trades fail-fast diagnostics for auth-path availability and delegates access control to binding/firewall; the spec captures the decision even if the ADR is recorded separately.
- The Ruleset dump exposes raw deny targets and Reasons by design; it must remain on the private admin listener and is not intended to be proxied through nginx.
- The existing spec's previous out-of-scope item for metrics is superseded only for the metrics and Ruleset dump behavior described here; other out-of-scope items remain.
