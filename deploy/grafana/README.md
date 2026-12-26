# nauthd Grafana dashboard

[`nauthd.json`](nauthd.json) is an importable Grafana dashboard for nauthd's
Prometheus metrics (nauthd → Prometheus → Grafana).

It uses a `${DS_PROMETHEUS}` data-source variable, so it imports into any stack,
plus chained `Job` / `Instance` variables that default to All — multiple nauthd
instances aggregate cleanly, and you can drill into one. All metric names were
verified against nauthd's live `/metrics` exposition.

## 1. Expose nauthd's metrics

Enable the private admin listener in `config.yaml` (disabled by default):

```yaml
admin:
  listen: "127.0.0.1:9090"
```

It serves `GET /metrics` (Prometheus text format), `GET /ruleset` (the active
Ruleset snapshot), and `GET /policy` (the compiled inline Policy DSL). It has
no TLS or authentication — keep it on loopback or behind a firewall, and let
Prometheus scrape it from there.

## 2. Scrape it with Prometheus

```yaml
scrape_configs:
  - job_name: nauthd
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

The dashboard's rates use `$__rate_interval`, which adapts to your scrape
interval automatically.

## 3. Load the dashboard into Grafana

### Option A — UI import

Dashboards → New → Import → upload `nauthd.json` → pick your Prometheus data
source.

### Option B — HTTP API

```bash
GRAFANA="https://grafana.example.com"   # your Grafana base URL
TOKEN="..."                             # API token with dashboards:write

jq -s '{dashboard: .[0], overwrite: true, message: "nauthd dashboard push"}' \
  nauthd.json > /tmp/nauthd-payload.json
jq empty /tmp/nauthd-payload.json   # validate before sending

curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  "$GRAFANA/api/dashboards/db" -d @/tmp/nauthd-payload.json \
  | jq '{status, uid, version, url}'
# expect: status="success", uid="nauthd", version increments on each push

curl -s -H "Authorization: Bearer $TOKEN" "$GRAFANA/api/dashboards/uid/nauthd" \
  | jq '{title: .dashboard.title, panels: (.dashboard.panels | length)}'
# expect: title="nauthd", panels=33
```

### Option C — file provisioning

```yaml
# /etc/grafana/provisioning/dashboards/nauthd.yaml
apiVersion: 1
providers:
  - name: nauthd
    type: file
    options:
      path: /var/lib/grafana/dashboards
```

Copy `nauthd.json` into that directory; the data-source variable resolves on
first load.

## Layout

| Row | Panels |
|---|---|
| Decisions | rate, deny share, invalid-identity share, p99 latency; rate by outcome, latency quantiles |
| Ruleset & Refresh | active Rules, Whitelist entries, time since last successful Refresh, Refresh failures (1h); Refresh rate/duration quantiles/age |
| Policy | Policy rules, filter macros, bandwidth-limited allows, evaluations rate; evaluations by outcome, Policy rule matches, evaluation duration quantiles |
| Sources (HTTP) | fetch attempts/errors/retries per Source; fetch duration p95, fetch age, Rules skipped in last Refresh |
| Process | resident memory, goroutines |

## Metric reference

| Metric | Kind | Labels |
|---|---|---|
| `nauthd_auth_requests_total` | counter | `outcome` = allow \| deny \| invalid_identity |
| `nauthd_auth_request_duration_seconds` | histogram | — |
| `nauthd_refresh_total` | counter | `outcome` = success \| failure |
| `nauthd_refresh_duration_seconds` | histogram | — |
| `nauthd_refresh_last_success_timestamp_seconds` | gauge | — |
| `nauthd_refresh_last_failure_timestamp_seconds` | gauge | — (not used by the dashboard; the failures counter covers the signal) |
| `nauthd_rules` | gauge | — |
| `nauthd_whitelist_entries` | gauge | — |
| `nauthd_source_fetch_attempts_total` | counter | `source` |
| `nauthd_source_fetch_errors_total` | counter | `source` |
| `nauthd_source_fetch_retries_total` | counter | `source` |
| `nauthd_source_fetch_duration_seconds` | histogram | `source` |
| `nauthd_source_last_success_timestamp_seconds` | gauge | `source` |
| `nauthd_source_rules_skipped_last_refresh` | gauge | `source` |
| `nauthd_policy_evaluations_total` | counter | `outcome` = allow \| deny \| default_allow |
| `nauthd_policy_evaluation_duration_seconds` | histogram | — |
| `nauthd_policy_rule_matches_total` | counter | `policy_rule`, `action` = allow \| deny \| goto |
| `nauthd_policy_bandwidth_limited_total` | counter | — |
| `nauthd_policy_rules` | gauge | — |
| `nauthd_policy_filter_macros` | gauge | — |

Plus the standard Go runtime and process metrics (`go_goroutines`,
`process_resident_memory_bytes`, …) emitted by the VictoriaMetrics library.

## Notes

- The **Sources** row covers HTTP Sources only — inline Sources have no fetch
  metrics, so those panels stay empty for inline-only deployments.
- **Policy** metrics count only actual Policy evaluations. Requests skipped by
  invalid Client identity, the Whitelist, or a deny Rule (and deployments with
  no Policy configured) leave Policy evaluation counters at zero; subtract from
  auth metrics to estimate how often the Policy pipeline is reached. Policy
  rule match labels are bounded to configured Policy rule names and fixed
  actions.
- "Time since last successful Refresh" thresholds (yellow 2 min, red 5 min)
  assume the default `refresh.interval` of 60s — adjust for your interval.
- Until a Refresh or Source fetch first succeeds, its `last_success` gauge
  reads 0, so the age panels/stats show an epoch-sized value. That is itself a
  useful "never succeeded" signal.
- `$__rate_interval` requires Grafana 7.2+.
