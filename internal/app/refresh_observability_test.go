package app

import (
	"encoding/json"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitForMetrics(t *testing.T, adminAddr string, predicate func(map[string]float64) bool) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastBody string
	for {
		body, samples := scrapeMetrics(t, adminAddr)
		lastBody = body
		if predicate(samples) {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics condition not met; last body:\n%s", lastBody)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRefreshMetricsInitialScrapeReflectsInlineRulesetWithBlockedHTTPSource(t *testing.T) {
	started := make(chan struct{})
	releaseCh := make(chan struct{})
	var startedOnce sync.Once
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		startedOnce.Do(func() { close(started) })
		select {
		case <-releaseCh:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.0/24","reasons":["remote"]}]}`)
	}))
	t.Cleanup(source.Close)
	t.Cleanup(release)

	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
    - "10.1.2.3/8"
refresh:
  interval: 1h
  http:
    timeout: 5s
    retries: 0
sources:
  - name: inline-source
    type: inline
    entries:
      - cidr: "192.0.2.0/24"
        reason: "inline-cidr"
      - user_agent: "InlineBot/1.0"
        reason: "inline-ua"
  - name: remote-blocked
    type: http
    format: simple
    url: %q
`, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP source was never fetched for the initial Refresh")
	}

	body, samples := scrapeMetrics(t, adminAddr)
	for _, want := range []string{
		"# HELP nauthd_refresh_total\n",
		"# TYPE nauthd_refresh_total counter",
		"# HELP nauthd_refresh_duration_seconds\n",
		"# TYPE nauthd_refresh_duration_seconds histogram",
		"# HELP nauthd_refresh_last_success_timestamp_seconds\n",
		"# TYPE nauthd_refresh_last_success_timestamp_seconds gauge",
		"# HELP nauthd_refresh_last_failure_timestamp_seconds\n",
		"# TYPE nauthd_refresh_last_failure_timestamp_seconds gauge",
		"# HELP nauthd_rules\n",
		"# TYPE nauthd_rules gauge",
		"# HELP nauthd_whitelist_entries\n",
		"# TYPE nauthd_whitelist_entries gauge",
		"# HELP nauthd_source_fetch_attempts_total\n",
		"# TYPE nauthd_source_fetch_attempts_total counter",
		"# HELP nauthd_source_fetch_errors_total\n",
		"# TYPE nauthd_source_fetch_errors_total counter",
		"# HELP nauthd_source_fetch_retries_total\n",
		"# TYPE nauthd_source_fetch_retries_total counter",
		"# HELP nauthd_source_fetch_duration_seconds\n",
		"# TYPE nauthd_source_fetch_duration_seconds histogram",
		"# HELP nauthd_source_last_success_timestamp_seconds\n",
		"# TYPE nauthd_source_last_success_timestamp_seconds gauge",
		"# HELP nauthd_source_rules_skipped_last_refresh\n",
		"# TYPE nauthd_source_rules_skipped_last_refresh gauge",
		"\ngo_goroutines ",
		"\nprocess_resident_memory_bytes ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /metrics body missing %q:\n%s", want, body)
		}
	}

	if got := prometheusValue(t, samples, "nauthd_rules"); got != 2 {
		t.Errorf("nauthd_rules = %v, want 2", got)
	}
	if got := prometheusValue(t, samples, "nauthd_whitelist_entries"); got != 1 {
		t.Errorf("nauthd_whitelist_entries = %v, want 1 canonical whitelist entry", got)
	}
	for sample, want := range map[string]float64{
		`nauthd_refresh_total{outcome="success"}`:                               0,
		`nauthd_refresh_total{outcome="failure"}`:                               0,
		"nauthd_refresh_last_success_timestamp_seconds":                         0,
		"nauthd_refresh_last_failure_timestamp_seconds":                         0,
		`nauthd_source_fetch_attempts_total{source="remote-blocked"}`:           0,
		`nauthd_source_fetch_errors_total{source="remote-blocked"}`:             0,
		`nauthd_source_fetch_retries_total{source="remote-blocked"}`:            0,
		`nauthd_source_fetch_duration_seconds_count{source="remote-blocked"}`:   0,
		`nauthd_source_fetch_duration_seconds_sum{source="remote-blocked"}`:     0,
		`nauthd_source_last_success_timestamp_seconds{source="remote-blocked"}`: 0,
		`nauthd_source_rules_skipped_last_refresh{source="remote-blocked"}`:     0,
	} {
		if got := prometheusValue(t, samples, sample); got != want {
			t.Errorf("%s = %v, want %v", sample, got, want)
		}
	}

	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "nauthd_source_") && strings.Contains(line, `source="inline-source"`) {
			t.Errorf("inline Source emitted HTTP fetch metric line %q", line)
		}
	}

	app.stop(t)
}

func TestRefreshMetricsRecordSuccessfulRefreshAndSourceMetrics(t *testing.T) {
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, `{
		  "findings": [
		    {"target": "203.0.113.0/24", "reasons": ["remote-cidr"]},
		    {"target": "198.51.100.7", "reasons": ["remote-ip"]},
		    {"target": "not-an-ip", "reasons": ["skipped"]}
		  ],
		  "findings_ua": [
		    {"target": "RemoteBot/1.0", "reasons": ["remote-ua"]}
		  ]
		}`)
	}))
	t.Cleanup(source.Close)

	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 0
sources:
  - name: inline-source
    type: inline
    entries:
      - cidr: "192.0.2.0/24"
        reason: "inline-cidr"
  - name: remote-simple
    type: http
    format: simple
    url: %q
`, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	body := waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="success"}`] >= 1
	})
	samples := parsePrometheusText(t, body)

	for sample, want := range map[string]float64{
		`nauthd_refresh_total{outcome="success"}`:       1,
		`nauthd_refresh_total{outcome="failure"}`:       0,
		"nauthd_refresh_last_failure_timestamp_seconds": 0,
		"nauthd_rules":             4,
		"nauthd_whitelist_entries": 1,
		`nauthd_source_fetch_attempts_total{source="remote-simple"}`:         1,
		`nauthd_source_fetch_errors_total{source="remote-simple"}`:           0,
		`nauthd_source_fetch_retries_total{source="remote-simple"}`:          0,
		`nauthd_source_fetch_duration_seconds_count{source="remote-simple"}`: 1,
		`nauthd_source_rules_skipped_last_refresh{source="remote-simple"}`:   1,
	} {
		if got := prometheusValue(t, samples, sample); got != want {
			t.Errorf("%s = %v, want %v", sample, got, want)
		}
	}
	if got := prometheusValue(t, samples, "nauthd_refresh_duration_seconds_count"); got != 1 {
		t.Errorf("refresh duration _count = %v, want 1", got)
	}
	if got := prometheusValue(t, samples, "nauthd_refresh_duration_seconds_sum"); got <= 0 {
		t.Errorf("refresh duration _sum = %v, want > 0", got)
	}
	if got := prometheusValue(t, samples, `nauthd_refresh_duration_seconds_bucket{le="+Inf"}`); got != 1 {
		t.Errorf("refresh duration +Inf bucket = %v, want 1", got)
	}
	if got := prometheusValue(t, samples, "nauthd_refresh_last_success_timestamp_seconds"); got <= 0 {
		t.Errorf("refresh last success timestamp = %v, want > 0", got)
	}
	if got := prometheusValue(t, samples, `nauthd_source_fetch_duration_seconds_sum{source="remote-simple"}`); got <= 0 {
		t.Errorf("source fetch duration _sum = %v, want > 0", got)
	}
	if got := prometheusValue(t, samples, `nauthd_source_fetch_duration_seconds_bucket{source="remote-simple",le="+Inf"}`); got != 1 {
		t.Errorf("source fetch duration +Inf bucket = %v, want 1", got)
	}
	if got := prometheusValue(t, samples, `nauthd_source_last_success_timestamp_seconds{source="remote-simple"}`); got <= 0 {
		t.Errorf("source last success timestamp = %v, want > 0", got)
	}

	rulesetRes := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
	if rulesetRes.status != 200 {
		t.Fatalf("GET /ruleset status = %d, want 200", rulesetRes.status)
	}
	dump := decodeDump(t, rulesetRes)
	if len(dump.Rules) != 4 || len(dump.Whitelist) != 1 {
		t.Errorf("/ruleset rules=%d whitelist=%d, want 4 and 1", len(dump.Rules), len(dump.Whitelist))
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "nauthd_source_") && strings.Contains(line, `source="inline-source"`) {
			t.Errorf("inline Source emitted HTTP fetch metric line %q", line)
		}
	}

	app.stop(t)
}

func TestRefreshMetricsRecordRetriesAttemptsErrorsAndDurations(t *testing.T) {
	var requests atomic.Int32
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(stdhttp.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.1","reasons":["recovered"]}]}`)
	}))
	t.Cleanup(source.Close)

	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 1
sources:
  - name: remote-retry
    type: http
    format: simple
    url: %q
`, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	body := waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="success"}`] >= 1
	})
	samples := parsePrometheusText(t, body)

	for sample, want := range map[string]float64{
		`nauthd_refresh_total{outcome="success"}`: 1,
		`nauthd_refresh_total{outcome="failure"}`: 0,
		"nauthd_rules": 1,
		`nauthd_source_fetch_attempts_total{source="remote-retry"}`:         2,
		`nauthd_source_fetch_errors_total{source="remote-retry"}`:           1,
		`nauthd_source_fetch_retries_total{source="remote-retry"}`:          1,
		`nauthd_source_fetch_duration_seconds_count{source="remote-retry"}`: 2,
		`nauthd_source_rules_skipped_last_refresh{source="remote-retry"}`:   0,
	} {
		if got := prometheusValue(t, samples, sample); got != want {
			t.Errorf("%s = %v, want %v", sample, got, want)
		}
	}
	if got := prometheusValue(t, samples, `nauthd_source_fetch_duration_seconds_bucket{source="remote-retry",le="+Inf"}`); got != 2 {
		t.Errorf("source fetch duration +Inf bucket = %v, want 2", got)
	}
	if got := prometheusValue(t, samples, `nauthd_source_last_success_timestamp_seconds{source="remote-retry"}`); got <= 0 {
		t.Errorf("source last success timestamp = %v, want > 0", got)
	}

	app.stop(t)
}

func TestRefreshMetricsFailedFirstRefreshKeepsInitialInlineRuleset(t *testing.T) {
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.WriteHeader(stdhttp.StatusInternalServerError)
	}))
	t.Cleanup(source.Close)

	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 0
sources:
  - name: inline-source
    type: inline
    entries:
      - cidr: "192.0.2.0/24"
        reason: "inline-cidr"
  - name: remote-failing
    type: http
    format: simple
    url: %q
`, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	body := waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="failure"}`] >= 1
	})
	samples := parsePrometheusText(t, body)

	for sample, want := range map[string]float64{
		`nauthd_refresh_total{outcome="success"}`:       0,
		`nauthd_refresh_total{outcome="failure"}`:       1,
		"nauthd_refresh_last_success_timestamp_seconds": 0,
		"nauthd_rules":             1,
		"nauthd_whitelist_entries": 1,
		`nauthd_source_fetch_attempts_total{source="remote-failing"}`:           1,
		`nauthd_source_fetch_errors_total{source="remote-failing"}`:             1,
		`nauthd_source_fetch_retries_total{source="remote-failing"}`:            0,
		`nauthd_source_fetch_duration_seconds_count{source="remote-failing"}`:   1,
		`nauthd_source_last_success_timestamp_seconds{source="remote-failing"}`: 0,
		`nauthd_source_rules_skipped_last_refresh{source="remote-failing"}`:     0,
	} {
		if got := prometheusValue(t, samples, sample); got != want {
			t.Errorf("%s = %v, want %v", sample, got, want)
		}
	}
	if got := prometheusValue(t, samples, "nauthd_refresh_duration_seconds_count"); got != 1 {
		t.Errorf("refresh duration _count = %v, want 1", got)
	}
	if got := prometheusValue(t, samples, "nauthd_refresh_duration_seconds_sum"); got <= 0 {
		t.Errorf("refresh duration _sum = %v, want > 0", got)
	}
	if got := prometheusValue(t, samples, "nauthd_refresh_last_failure_timestamp_seconds"); got <= 0 {
		t.Errorf("refresh last failure timestamp = %v, want > 0", got)
	}

	app.stop(t)
}

func TestRefreshMetricsFailedRefreshAfterSuccessKeepsActiveRulesetAndLastGoodValues(t *testing.T) {
	var failMode atomic.Bool
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if failMode.Load() {
			w.WriteHeader(stdhttp.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.1","reasons":["good"]},{"target":"not-an-ip","reasons":["skipped"]}]}`)
	}))
	t.Cleanup(source.Close)

	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
refresh:
  interval: 30ms
  http:
    timeout: 2s
    retries: 0
sources:
  - name: remote-flaky
    type: http
    format: simple
    url: %q
`, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="success"}`] >= 1
	})
	failMode.Store(true)
	waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="failure"}`] >= 1
	})

	_, base := scrapeMetrics(t, adminAddr)
	baseSuccess := prometheusValue(t, base, `nauthd_refresh_total{outcome="success"}`)
	baseFailure := prometheusValue(t, base, `nauthd_refresh_total{outcome="failure"}`)
	baseLastSuccess := prometheusValue(t, base, "nauthd_refresh_last_success_timestamp_seconds")
	baseRules := prometheusValue(t, base, "nauthd_rules")
	baseWhitelist := prometheusValue(t, base, "nauthd_whitelist_entries")
	baseSkipped := prometheusValue(t, base, `nauthd_source_rules_skipped_last_refresh{source="remote-flaky"}`)
	baseAttempts := prometheusValue(t, base, `nauthd_source_fetch_attempts_total{source="remote-flaky"}`)
	baseErrors := prometheusValue(t, base, `nauthd_source_fetch_errors_total{source="remote-flaky"}`)
	baseSourceLastSuccess := prometheusValue(t, base, `nauthd_source_last_success_timestamp_seconds{source="remote-flaky"}`)
	baseRefreshCount := prometheusValue(t, base, "nauthd_refresh_duration_seconds_count")
	baseRefreshSum := prometheusValue(t, base, "nauthd_refresh_duration_seconds_sum")

	body := waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="failure"}`] > baseFailure &&
			samples["nauthd_refresh_duration_seconds_count"] > baseRefreshCount
	})
	after := parsePrometheusText(t, body)

	if got := prometheusValue(t, after, `nauthd_refresh_total{outcome="success"}`); got != baseSuccess {
		t.Errorf("success counter = %v, want unchanged %v", got, baseSuccess)
	}
	if got := prometheusValue(t, after, `nauthd_refresh_total{outcome="failure"}`); got <= baseFailure {
		t.Errorf("failure counter = %v, want > %v", got, baseFailure)
	}
	if got := prometheusValue(t, after, "nauthd_refresh_last_success_timestamp_seconds"); got != baseLastSuccess {
		t.Errorf("last success timestamp = %v, want unchanged %v", got, baseLastSuccess)
	}
	if got := prometheusValue(t, after, "nauthd_refresh_last_failure_timestamp_seconds"); got <= 0 {
		t.Errorf("last failure timestamp = %v, want > 0", got)
	}
	if got := prometheusValue(t, after, "nauthd_rules"); got != baseRules {
		t.Errorf("nauthd_rules = %v, want unchanged %v", got, baseRules)
	}
	if got := prometheusValue(t, after, "nauthd_whitelist_entries"); got != baseWhitelist {
		t.Errorf("nauthd_whitelist_entries = %v, want unchanged %v", got, baseWhitelist)
	}
	if got := prometheusValue(t, after, `nauthd_source_rules_skipped_last_refresh{source="remote-flaky"}`); got != baseSkipped {
		t.Errorf("skipped_last_refresh = %v, want unchanged %v", got, baseSkipped)
	}
	if got := prometheusValue(t, after, `nauthd_source_last_success_timestamp_seconds{source="remote-flaky"}`); got != baseSourceLastSuccess {
		t.Errorf("source last success timestamp = %v, want unchanged %v", got, baseSourceLastSuccess)
	}
	if got := prometheusValue(t, after, `nauthd_source_fetch_attempts_total{source="remote-flaky"}`); got <= baseAttempts {
		t.Errorf("source attempts = %v, want > %v", got, baseAttempts)
	}
	if got := prometheusValue(t, after, `nauthd_source_fetch_errors_total{source="remote-flaky"}`); got <= baseErrors {
		t.Errorf("source errors = %v, want > %v", got, baseErrors)
	}
	if got := prometheusValue(t, after, "nauthd_refresh_duration_seconds_count"); got <= baseRefreshCount {
		t.Errorf("refresh duration _count = %v, want > %v", got, baseRefreshCount)
	}
	if got := prometheusValue(t, after, "nauthd_refresh_duration_seconds_sum"); got <= baseRefreshSum {
		t.Errorf("refresh duration _sum = %v, want > %v", got, baseRefreshSum)
	}

	app.stop(t)
}

func TestRefreshMetricsPerSourceSuccessUpdatesWithoutAbortedSkippedCount(t *testing.T) {
	var skipMode atomic.Bool
	var failMode atomic.Bool
	sourceA := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if skipMode.Load() {
			_, _ = io.WriteString(w, `{"findings":[
			  {"target":"198.51.100.1/32","reasons":["a-good"]},
			  {"target":"not-an-ip-1","reasons":["bad-a-1"]},
			  {"target":"not-an-ip-2","reasons":["bad-a-2"]}
			]}`)
			return
		}
		_, _ = io.WriteString(w, `{"findings":[
		  {"target":"198.51.100.1/32","reasons":["a-good"]},
		  {"target":"not-an-ip","reasons":["bad-a"]}
		]}`)
	}))
	t.Cleanup(sourceA.Close)
	sourceB := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if failMode.Load() {
			w.WriteHeader(stdhttp.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.1/32","reasons":["b-good"]}]}`)
	}))
	t.Cleanup(sourceB.Close)

	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
refresh:
  interval: 30ms
  http:
    timeout: 2s
    retries: 0
sources:
  - name: source-a
    type: http
    format: simple
    url: %q
  - name: source-b
    type: http
    format: simple
    url: %q
`, adminAddr, sourceA.URL, sourceB.URL))
	app := startRunServer(t, cfgPath, nil)

	waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="success"}`] >= 1
	})
	failMode.Store(true)
	waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="failure"}`] >= 1
	})

	_, base := scrapeMetrics(t, adminAddr)
	baseFailure := prometheusValue(t, base, `nauthd_refresh_total{outcome="failure"}`)
	baseOverallLastSuccess := prometheusValue(t, base, "nauthd_refresh_last_success_timestamp_seconds")
	baseRules := prometheusValue(t, base, "nauthd_rules")
	baseWhitelist := prometheusValue(t, base, "nauthd_whitelist_entries")
	baseSkippedA := prometheusValue(t, base, `nauthd_source_rules_skipped_last_refresh{source="source-a"}`)
	baseLastSuccessA := prometheusValue(t, base, `nauthd_source_last_success_timestamp_seconds{source="source-a"}`)
	baseLastSuccessB := prometheusValue(t, base, `nauthd_source_last_success_timestamp_seconds{source="source-b"}`)
	if baseSkippedA != 1 {
		t.Fatalf("initial source-a skipped_last_refresh = %v, want 1", baseSkippedA)
	}

	skipMode.Store(true)
	body := waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="failure"}`] > baseFailure &&
			samples[`nauthd_source_last_success_timestamp_seconds{source="source-a"}`] > baseLastSuccessA
	})
	after := parsePrometheusText(t, body)

	if got := prometheusValue(t, after, `nauthd_source_rules_skipped_last_refresh{source="source-a"}`); got != baseSkippedA {
		t.Errorf("source-a skipped_last_refresh after aborted Refresh = %v, want unchanged %v", got, baseSkippedA)
	}
	if got := prometheusValue(t, after, `nauthd_source_last_success_timestamp_seconds{source="source-a"}`); got <= baseLastSuccessA {
		t.Errorf("source-a last success timestamp = %v, want > %v after its own successful load", got, baseLastSuccessA)
	}
	if got := prometheusValue(t, after, `nauthd_source_last_success_timestamp_seconds{source="source-b"}`); got != baseLastSuccessB {
		t.Errorf("source-b last success timestamp = %v, want unchanged %v", got, baseLastSuccessB)
	}
	if got := prometheusValue(t, after, "nauthd_refresh_last_success_timestamp_seconds"); got != baseOverallLastSuccess {
		t.Errorf("refresh last success timestamp = %v, want unchanged %v", got, baseOverallLastSuccess)
	}
	if got := prometheusValue(t, after, "nauthd_rules"); got != baseRules {
		t.Errorf("nauthd_rules = %v, want unchanged %v", got, baseRules)
	}
	if got := prometheusValue(t, after, "nauthd_whitelist_entries"); got != baseWhitelist {
		t.Errorf("nauthd_whitelist_entries = %v, want unchanged %v", got, baseWhitelist)
	}
	if got := prometheusValue(t, after, "nauthd_refresh_last_failure_timestamp_seconds"); got <= 0 {
		t.Errorf("refresh last failure timestamp = %v, want > 0", got)
	}

	app.stop(t)
}

func TestRefreshMetricsInlineOnlyConfigOmitsHTTPSourceSeries(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
    - "10.1.2.3/8"
refresh:
  interval: 1h
sources:
  - name: inline-only
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "first"
      - cidr: "203.0.113.9/24"
        reason: "second"
      - user_agent: "BadBot/1.0"
        reason: "ua"
`, adminAddr))
	app := startRunServer(t, cfgPath, nil)

	body := waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		return samples[`nauthd_refresh_total{outcome="success"}`] >= 1
	})
	samples := parsePrometheusText(t, body)

	if got := prometheusValue(t, samples, "nauthd_rules"); got != 2 {
		t.Errorf("nauthd_rules = %v, want 2 canonical merged rules", got)
	}
	if got := prometheusValue(t, samples, "nauthd_whitelist_entries"); got != 1 {
		t.Errorf("nauthd_whitelist_entries = %v, want 1 canonical whitelist entry", got)
	}
	if strings.Contains(body, "nauthd_source_") {
		t.Errorf("inline-only config emitted HTTP Source metrics:\n%s", body)
	}
	if strings.Contains(body, "inline-only") {
		t.Errorf("inline-only config emitted inline Source label:\n%s", body)
	}
	rulesetRes := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
	dump := decodeDump(t, rulesetRes)
	if len(dump.Rules) != 2 || len(dump.Whitelist) != 1 {
		t.Errorf("/ruleset rules=%d whitelist=%d, want 2 and 1", len(dump.Rules), len(dump.Whitelist))
	}

	app.stop(t)
}

func TestRefreshMetricsConcurrentSwapsScrapesAndAuth(t *testing.T) {
	const payloadA = `{"findings":[
	  {"target":"203.0.113.0/24","reasons":["common"]},
	  {"target":"198.51.100.0/24","reasons":["alpha"]}
	]}`
	const payloadB = `{"findings":[
	  {"target":"203.0.113.0/24","reasons":["common"]},
	  {"target":"198.51.100.0/24","reasons":["alpha"]},
	  {"target":"192.0.2.0/24","reasons":["bravo"]}
	]}`
	var fetches atomic.Int32
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if fetches.Add(1)%2 == 0 {
			_, _ = io.WriteString(w, payloadA)
			return
		}
		_, _ = io.WriteString(w, payloadB)
	}))
	t.Cleanup(source.Close)

	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
refresh:
  interval: 3ms
  http:
    timeout: 2s
    retries: 0
sources:
  - name: toggling-source
    type: http
    format: simple
    url: %q
`, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	waitForMetrics(t, adminAddr, func(samples map[string]float64) bool {
		rules := samples["nauthd_rules"]
		return (rules == 2 || rules == 3) &&
			samples[`nauthd_source_fetch_attempts_total{source="toggling-source"}`] >= 1
	})

	const workers = 6
	const iterations = 15
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				metricsRes := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics")
				if metricsRes.status != 200 {
					errCh <- fmt.Errorf("GET /metrics status = %d, want 200", metricsRes.status)
					return
				}
				samples, err := parsePrometheusSamples(metricsRes.body)
				if err != nil {
					errCh <- err
					return
				}
				rules, ok := samples["nauthd_rules"]
				if !ok || (rules != 2 && rules != 3) {
					errCh <- fmt.Errorf("nauthd_rules = %v (present=%v), want 2 or 3", rules, ok)
					return
				}
				if got := samples["nauthd_whitelist_entries"]; got != 1 {
					errCh <- fmt.Errorf("nauthd_whitelist_entries = %v, want 1", got)
					return
				}
				if got := samples[`nauthd_refresh_total{outcome="success"}`]; got < 1 {
					errCh <- fmt.Errorf("refresh success counter = %v, want >= 1", got)
					return
				}
				if got := samples[`nauthd_source_fetch_attempts_total{source="toggling-source"}`]; got < 1 {
					errCh <- fmt.Errorf("source fetch attempts = %v, want >= 1", got)
					return
				}

				rulesetRes := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
				if rulesetRes.status != 200 || rulesetRes.contentType != "application/json" {
					errCh <- fmt.Errorf("GET /ruleset status=%d contentType=%q, want 200 application/json", rulesetRes.status, rulesetRes.contentType)
					return
				}
				var dump dumpResponse
				if err := json.Unmarshal([]byte(rulesetRes.body), &dump); err != nil {
					errCh <- fmt.Errorf("decode /ruleset body: %w", err)
					return
				}
				if (len(dump.Rules) != 2 && len(dump.Rules) != 3) || len(dump.Whitelist) != 1 {
					errCh <- fmt.Errorf("GET /ruleset rules=%d whitelist=%d, want 2 or 3 and 1", len(dump.Rules), len(dump.Whitelist))
					return
				}

				authRes := requestAuth(t, nil, "GET", app.baseURL+"/", "203.0.113.7", "")
				if authRes.status != 403 || authRes.rejectReason != "common" {
					errCh <- fmt.Errorf("auth status=%d rejectReason=%q, want 403 common", authRes.status, authRes.rejectReason)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	app.stop(t)
}

func parsePrometheusSamples(body string) (map[string]float64, error) {
	samples := make(map[string]float64)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.LastIndexByte(line, ' ')
		if idx < 0 {
			continue
		}
		name := line[:idx]
		value, err := strconv.ParseFloat(line[idx+1:], 64)
		if err != nil {
			if strings.HasPrefix(name, "nauthd_") {
				return nil, fmt.Errorf("parse nauthd sample %q: %w", line, err)
			}
			continue
		}
		samples[name] = value
	}
	return samples, nil
}
