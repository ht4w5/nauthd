# Observability for the Policy DSL pipeline

## Context

nauthd now evaluates an optional inline Policy DSL after the deny Ruleset (ADR-0004).
The private admin listener exposes `GET /metrics` and `GET /ruleset`, and the
Prometheus/Grafana dashboard covers auth, Refresh, and Source metrics, but the
Policy pipeline is invisible: operators cannot inspect the active compiled Policy
and no metrics describe whether or how Policy evaluated requests.

Goal: expose the compiled Policy at `GET /policy` on the private admin listener
and add bounded Prometheus metrics for Policy evaluation, without changing
Decision semantics, the nginx response contract, config schema, or logging
normal per-request Decisions.

Confirmed decisions:

- `/policy` mirrors the configured Policy schema with rules in evaluation order.
- Metrics cover actual Policy evaluations, per-rule matches, evaluation
  duration, bandwidth-limited allows, and static Policy size.
- No new per-request Policy logs; startup `info` summary gains `policy_rules`.
- Update the Grafana dashboard, metric reference README, and ADR-0004 note.

## Approach

### 1. Compiled Policy inspection metadata

In `internal/domain/policy` keep the domain free of HTTP/metrics concerns and
expose immutable views of the compiled Policy:

- Retain copy-on-compile source metadata: `reason_regex` source string, copies
  of `filter_macros` definitions, and each rule's original `filter` text plus
  copied action values. Reuse the existing `policy.Rule` shape
  (`Name`, `Filter`, `Allow`, `Deny`, `Goto`) as the inspection view.
- Add accessors with nil-safe behavior:
  - `Rules() []Rule` — deep copy, configured evaluation order.
  - `FilterMacros() map[string]string` — copy, non-nil empty map.
  - `ReasonRegex() string`.
  - `RuleCount() int`, `MacroCount() int` for metrics/startup summary.
- Add a detailed evaluation result (keep existing `Evaluate(client.Identity)
  acl.Decision` as a wrapper so domain tests/callers stay stable):
  - `EvaluateDetailed(identity) Evaluation` returning `Decision`, final `Outcome`
    (`allow`, `deny`, `default_allow`), and matched rule name/action info needed
    by rule-match metrics.
  - A matched rule records the action that fired (`allow`, `deny`, or `goto`).
    Goto target matches are separate matches; falling off the end is
    `default_allow`. The defensive evaluation-limit guard reports `deny`.

### 2. `GET /policy` admin endpoint

In `internal/infra/admin/handler.go` add `/policy` alongside `/metrics` and
`/ruleset`, with the same read-only contract: `GET` only (`405` + `Allow: GET`
otherwise), unknown paths `404`, no per-request logging, one immutable compiled
Policy read per request (Policy is static config, so no store/snapshot reader is
needed).

Response `Content-Type: application/json`:

```json
{
  "reason_regex": "^[a-z0-9._-]+$",
  "filter_macros": {
    "bad_bot": "agent regex \"^BadBot/[0-9]+$\""
  },
  "rules": [
    {
      "name": "deny-admin-untrusted",
      "filter": "...",
      "deny": {"reason": "policy-blocked"}
    },
    {
      "name": "throttle-public-media",
      "filter": "...",
      "allow": {"bandwidth": 102400}
    },
    {
      "name": "route-legacy",
      "filter": "...",
      "goto": {"rule": "deny-legacy-untrusted"}
    }
  ]
}
```

- Rules stay in configured evaluation order; only one action object per rule.
- `allow` with no bandwidth serializes as `"allow": {}`; `filter_macros` maps
  have deterministic JSON key order via `encoding/json`.
- No Policy configured: `{"reason_regex":"","filter_macros":{},"rules":[]}`;
  empty arrays/objects must serialize as `[]`/`{}`, never `null`.
- Extend `admin.NewHandler` to accept the compiled Policy (nil-safe); pass
  `cfg.CompiledPolicy()` from `internal/app/app.go`.
- Filter strings/UA/regex values are surfaced only on the private admin listener,
  matching the existing `/ruleset` exposure decision.

### 3. Policy metrics and observation wiring

Add `internal/infra/metrics/policy.go` using the existing private
`Registry`/`vmetrics` set, fixed outcome labels, and configured-rule labels only
(same bounded-cardinality pattern as Source names):

- `nauthd_policy_evaluations_total{outcome="allow|deny|default_allow"}`
  - Counts one series increment per actual Policy evaluation only.
  - Requests skipped by invalid Client identity, Whitelist, or deny Ruleset do
    not increment these (derivable by subtracting from auth metrics).
  - No Policy / empty Policy configured: metric remains present at zero.
- `nauthd_policy_evaluation_duration_seconds` — classical histogram measuring
  only Policy evaluation, with fine-grained buckets roughly 100ns–5ms
  (`1e-7` … `5e-3`) so sub-microsecond evaluation is visible.
- `nauthd_policy_rule_matches_total{rule="<configured-name>",action="allow|deny|goto"}`
  — one pre-registered zero series per configured rule (escaped label values
  via existing `escapeLabelValue`; skip series when no Policy/rules exist).
  Counts every matched rule including goto rules and goto targets.
- `nauthd_policy_bandwidth_limited_total` — label-free counter incremented when
  an allow decision carries `BandwidthLimit > 0`.
- `nauthd_policy_rules` and `nauthd_policy_filter_macros` gauges — configured
  Policy size, zero when absent.

Observation plumbing stays in the app layer:

- Add a nil-safe Policy observer interface/observation type in
  `internal/app/authorize` (duration, outcome, matched rule name/action,
  bandwidth limit).
- `authorize.Service` times only `EvaluateDetailed` and notifies its observer
  after evaluating a configured non-empty Policy. Skips observation when the
  Policy is nil/empty or when Ruleset/Whitelist decided the request.
- New `internal/app/policy_observer.go` adapts authorize observations to
  `metrics.PolicyMetrics`; `internal/app/compose.go` constructs
  `Registry.NewPolicyMetrics(...)` once and injects the observer into
  `authorize.New` (keep existing call sites easy via optional/observer arg).
- No per-request Policy log lines. `internal/app/app.go` startup `info` summary
  gains `policy_rules` (configured rule count, including `0` when absent).

## Files to modify

- `internal/domain/policy/policy.go` — compile-time metadata retention, accessors,
  detailed evaluation result; `policy_test.go` additions (or a focused new test
  file).
- `internal/app/authorize/service.go` (+ `service_test.go`) — observer seam and
  timed Policy evaluation.
- `internal/app/policy_observer.go` (new) — metrics observer adapter.
- `internal/infra/metrics/policy.go` (new) — Policy metric catalog and registration.
- `internal/infra/admin/handler.go` — `/policy` route and JSON response.
- `internal/app/compose.go` — Policy metrics/observer wiring.
- `internal/app/app.go` — pass compiled Policy to admin handler; add
  `policy_rules` to startup summary.
- `internal/app/policy_dump_test.go` / `policy_observability_test.go` (new) —
  app seam endpoint, metric, log, and concurrency tests; adapt
  `ruleset_dump_test.go` no-logging coverage and `logging_test.go` startup summary.
- `deploy/grafana/nauthd.json` — new Policy row/panels.
- `deploy/grafana/README.md` — metric reference, layout, panel-count expectation.
- `docs/adr/0004-policy-dsl-after-deny-rules.md` — record `/policy` and metrics
  exposure on the private admin listener.

## Reuse

- `policy.Rule` and existing `Compile` validation for dump shape/source metadata.
- `admin` `/ruleset` route, status/405/404 contract, and JSON writing style.
- `metrics.Registry` private set, `PrometheusHistogramExt`, counters/gauges, and
  `escapeLabelValue` from `internal/infra/metrics/refresh.go`.
- App-layer observer pattern (`refresh.Observer`, `auth_observer.go`,
  `refresh_observer.go`, `fanoutObserver`) and nil-safe observer guards.
- App seam test helpers: `writeConfig`, `startRunServer`, `requestAdmin`,
  `requestAuth`, `scrapeMetrics`, `parsePrometheusText`, `requestAdmin`/`auth`
  helpers; existing no-per-request-logging test pattern.
- Existing startup summary field style in `internal/app/app.go` and
  `logging_test.go`.

## Steps

- [x] Add compile-time source metadata, accessors, and `EvaluateDetailed` result
      to `internal/domain/policy`; keep `Evaluate` behavior compatible.
- [x] Add `/policy` response encoding and route to admin handler; pass compiled
      Policy from app composition.
- [x] Add `metrics.PolicyMetrics` with outcome counters, duration histogram,
      per-rule match counters, bandwidth counter, and size gauges.
- [x] Add `authorize` Policy observer hook and timed evaluation, app metrics
      observer adapter, and compose wiring.
- [x] Add `policy_rules` to startup `info` summary; keep per-request Policy
      logging absent.
- [x] Add/update app seam tests for `/policy`, Policy metrics, logs, and race
      safety; add domain tests for metadata/evaluation details.
- [x] Update Grafana dashboard, README metric reference/panel count, and ADR-0004.

## Verification

- Domain tests: `EvaluateDetailed` reports outcomes/matched rules for allow,
  deny, goto chain, goto fallthrough, default allow, nil/empty Policy, and guard;
  accessors return configured order, copied values, and empty non-nil collections.
- Admin seam tests: exact `/policy` JSON schema/order/empty defaults (no `null`),
  query string returns same static body, `405` + `Allow: GET` for other methods,
  `404` for unknown paths, no per-request logs, and `/policy` works with and
  without configured Policy.
- Metrics seam tests: skipped requests (invalid identity, Whitelist, deny Rule)
  do not increment Policy evaluations; allow/deny/default_allow counters,
  per-rule `allow`/`deny`/`goto` matches, bandwidth-limited counter,
  duration `_count`/`_sum`/buckets, and Policy size gauges all match requests;
  no-Policy config exposes base zero series with no rule series; concurrent
  auth/scrape updates stay race-free.
- Logging tests: startup summary includes `policy_rules`; no normal per-request
  Policy logs or raw filter/identity values appear in logs.
- Run formatting, focused package tests, `go test ./...`, `go test -race ./...`,
  Makefile build/lint targets, and validate dashboard JSON with `jq empty`.
