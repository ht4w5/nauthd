package app

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func policyObservabilityConfig(adminAddr, logLevel, logOutput string) string {
	return fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: %s
  output: %s
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
sources:
  - name: deny-source
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "deny-rule"
policy:
  reason_regex: '^dsl-'
  filter_macros:
    blocked_agent: 'agent keyword "blocked"'
  rules:
    - name: deny-admin
      filter: 'uri prefix "/admin" and not agent keyword "trusted"'
      deny:
        reason: "dsl-admin-denied"
    - name: deny-bad-agent
      filter: 'macro blocked_agent'
      deny:
        reason: "dsl-agent-denied"
    - name: throttle-media
      filter: 'uri prefix "/media/"'
      allow:
        bandwidth: 102400
    - name: allow-unlimited
      filter: 'uri prefix "/open/"'
      allow: {}
    - name: route-legacy
      filter: 'uri prefix "/legacy/"'
      goto:
        rule: legacy-deny
    - name: legacy-deny
      filter: 'uri prefix "/legacy/" and agent keyword "bad-legacy"'
      deny:
        reason: "dsl-legacy-denied"
    - name: legacy-after
      filter: 'uri prefix "/legacy/"'
      allow:
        bandwidth: 777
`, logLevel, logOutput, adminAddr)
}

func assertPrometheusSamples(t *testing.T, samples map[string]float64, want map[string]float64) {
	t.Helper()
	for sample, wantValue := range want {
		if got := prometheusValue(t, samples, sample); got != wantValue {
			t.Errorf("%s = %v, want %v", sample, got, wantValue)
		}
	}
}

func policyHistogramBuckets(t *testing.T, samples map[string]float64, name string) []float64 {
	t.Helper()
	prefix := name + `_bucket{le="`
	type bucket struct {
		le    float64
		count float64
	}
	var buckets []bucket
	for sample, count := range samples {
		if !strings.HasPrefix(sample, prefix) || !strings.HasSuffix(sample, `"}`) {
			continue
		}
		raw := strings.TrimSuffix(strings.TrimPrefix(sample, prefix), `"}`)
		le := math.Inf(1)
		if raw != "+Inf" {
			parsed, err := strconv.ParseFloat(raw, 64)
			if err != nil {
				t.Fatalf("parse histogram bucket %q: %v", sample, err)
			}
			le = parsed
		}
		buckets = append(buckets, bucket{le: le, count: count})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].le < buckets[j].le })
	out := make([]float64, len(buckets))
	for i, b := range buckets {
		out[i] = b.count
	}
	return out
}

func assertHistogramCounts(t *testing.T, samples map[string]float64, name string, wantCount float64) {
	t.Helper()
	if got := prometheusValue(t, samples, name+"_count"); got != wantCount {
		t.Errorf("%s_count = %v, want %v", name, got, wantCount)
	}
	if got := prometheusValue(t, samples, name+"_sum"); got < 0 {
		t.Errorf("%s_sum = %v, want non-negative", name, got)
	}
	if wantCount > 0 && prometheusValue(t, samples, name+"_sum") <= 0 {
		t.Errorf("%s_sum = %v, want > 0 after evaluations", name, prometheusValue(t, samples, name+"_sum"))
	}
	counts := policyHistogramBuckets(t, samples, name)
	if len(counts) < 2 {
		t.Fatalf("%s buckets = %v, want finite buckets plus +Inf", name, counts)
	}
	prev := 0.0
	for i, count := range counts {
		if count < prev {
			t.Errorf("%s bucket %d count = %v decreased from %v", name, i, count, prev)
		}
		prev = count
	}
	if got := counts[len(counts)-1]; got != wantCount {
		t.Errorf("%s +Inf bucket = %v, want _count %v", name, got, wantCount)
	}
}

func TestPolicyMetricsReportEvaluationsMatchesDurationAndSize(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, policyObservabilityConfig(adminAddr, "error", "stderr"))
	app := startRunServer(t, cfgPath, nil)

	_, before := scrapeMetrics(t, adminAddr)
	assertPrometheusSamples(t, before, map[string]float64{
		`nauthd_policy_evaluations_total{outcome="allow"}`:                               0,
		`nauthd_policy_evaluations_total{outcome="deny"}`:                                0,
		`nauthd_policy_evaluations_total{outcome="default_allow"}`:                       0,
		"nauthd_policy_evaluation_duration_seconds_count":                                0,
		"nauthd_policy_evaluation_duration_seconds_sum":                                  0,
		"nauthd_policy_bandwidth_limited_total":                                          0,
		"nauthd_policy_rules":                                                            7,
		"nauthd_policy_filter_macros":                                                    1,
		`nauthd_policy_rule_matches_total{policy_rule="deny-admin",action="deny"}`:       0,
		`nauthd_policy_rule_matches_total{policy_rule="deny-bad-agent",action="deny"}`:   0,
		`nauthd_policy_rule_matches_total{policy_rule="throttle-media",action="allow"}`:  0,
		`nauthd_policy_rule_matches_total{policy_rule="allow-unlimited",action="allow"}`: 0,
		`nauthd_policy_rule_matches_total{policy_rule="route-legacy",action="goto"}`:     0,
		`nauthd_policy_rule_matches_total{policy_rule="legacy-deny",action="deny"}`:      0,
		`nauthd_policy_rule_matches_total{policy_rule="legacy-after",action="allow"}`:    0,
	})

	// Skipped requests: missing/invalid Client identity, Whitelist, and a
	// matching deny Rule must not evaluate or count the Policy.
	if res := requestAuth(t, nil, "GET", app.baseURL+"/", "", "x", "Nauthd-URI", "/media/video"); res.status != 200 || res.rejectReason != "" {
		t.Fatalf("invalid identity request = %+v, want allow", res)
	}
	if res := requestAuth(t, nil, "GET", app.baseURL+"/", "10.0.0.5", "x", "Nauthd-URI", "/admin/secret"); res.status != 200 || res.rejectReason != "" {
		t.Fatalf("whitelist request = %+v, want allow", res)
	}
	if res := requestAuth(t, nil, "GET", app.baseURL+"/", "203.0.113.5", "Mozilla", "Nauthd-URI", "/media/x"); res.status != 403 || res.rejectReason != "deny-rule" {
		t.Fatalf("deny rule request = %+v, want deny deny-rule", res)
	}

	// Actual Policy evaluations across outcomes, actions, goto chains, and
	// bandwidth limits.
	requests := []struct {
		name       string
		uri        string
		ua         string
		wantStatus int
		wantReason string
		wantBW     string
	}{
		{name: "policy deny action", uri: "/admin/users", ua: "Mozilla", wantStatus: 403, wantReason: "dsl-admin-denied"},
		{name: "policy deny via macro", uri: "/anything", ua: "blocked", wantStatus: 403, wantReason: "dsl-agent-denied"},
		{name: "policy allow with bandwidth", uri: "/media/video", ua: "Mozilla", wantStatus: 200, wantBW: "102400"},
		{name: "policy allow without bandwidth", uri: "/open/page", ua: "Mozilla", wantStatus: 200},
		{name: "policy default allow", uri: "/nothing", ua: "Mozilla", wantStatus: 200},
		{name: "goto target filter true denies", uri: "/legacy/page", ua: "bad-legacy", wantStatus: 403, wantReason: "dsl-legacy-denied"},
		{name: "goto target filter false falls through", uri: "/legacy/page", ua: "normal", wantStatus: 200, wantBW: "777"},
	}
	for _, tt := range requests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, "GET", app.baseURL+"/ignored", "198.51.100.1", tt.ua, "Nauthd-URI", tt.uri)
			if res.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d (reason %q)", res.status, tt.wantStatus, res.rejectReason)
			}
			if res.rejectReason != tt.wantReason {
				t.Fatalf("reject reason = %q, want %q", res.rejectReason, tt.wantReason)
			}
			if res.bandwidthLimit != tt.wantBW {
				t.Fatalf("bandwidth limit = %q, want %q", res.bandwidthLimit, tt.wantBW)
			}
			if res.body != "" {
				t.Fatalf("body = %q, want empty", res.body)
			}
		})
	}

	afterBody, after := scrapeMetrics(t, adminAddr)
	assertPrometheusSamples(t, after, map[string]float64{
		`nauthd_policy_evaluations_total{outcome="allow"}`:                               3,
		`nauthd_policy_evaluations_total{outcome="deny"}`:                                3,
		`nauthd_policy_evaluations_total{outcome="default_allow"}`:                       1,
		"nauthd_policy_bandwidth_limited_total":                                          2,
		"nauthd_policy_rules":                                                            7,
		"nauthd_policy_filter_macros":                                                    1,
		`nauthd_policy_rule_matches_total{policy_rule="deny-admin",action="deny"}`:       1,
		`nauthd_policy_rule_matches_total{policy_rule="deny-bad-agent",action="deny"}`:   1,
		`nauthd_policy_rule_matches_total{policy_rule="throttle-media",action="allow"}`:  1,
		`nauthd_policy_rule_matches_total{policy_rule="allow-unlimited",action="allow"}`: 1,
		`nauthd_policy_rule_matches_total{policy_rule="route-legacy",action="goto"}`:     2,
		`nauthd_policy_rule_matches_total{policy_rule="legacy-deny",action="deny"}`:      1,
		`nauthd_policy_rule_matches_total{policy_rule="legacy-after",action="allow"}`:    1,
		// Auth counters include skipped decisions; Policy counters do not.
		`nauthd_auth_requests_total{outcome="allow"}`:            5,
		`nauthd_auth_requests_total{outcome="deny"}`:             4,
		`nauthd_auth_requests_total{outcome="invalid_identity"}`: 1,
	})
	assertHistogramCounts(t, after, "nauthd_policy_evaluation_duration_seconds", 7)

	for _, wantMetadata := range []string{
		"# HELP nauthd_policy_evaluations_total\n",
		"# TYPE nauthd_policy_evaluations_total counter\n",
		"# HELP nauthd_policy_evaluation_duration_seconds\n",
		"# TYPE nauthd_policy_evaluation_duration_seconds histogram\n",
		"# HELP nauthd_policy_rule_matches_total\n",
		"# TYPE nauthd_policy_rule_matches_total counter\n",
		"# HELP nauthd_policy_bandwidth_limited_total\n",
		"# TYPE nauthd_policy_bandwidth_limited_total counter\n",
		"# HELP nauthd_policy_rules\n",
		"# TYPE nauthd_policy_rules gauge\n",
		"# HELP nauthd_policy_filter_macros\n",
		"# TYPE nauthd_policy_filter_macros gauge\n",
	} {
		if !strings.Contains(afterBody, wantMetadata) {
			t.Errorf("metrics missing metadata %q:\n%s", wantMetadata, afterBody)
		}
	}
	for _, forbidden := range []string{
		"198.51.100.1",
		"10.0.0.5",
		"203.0.113.5",
		"Mozilla",
		"bad-legacy",
		"/admin/users",
		"/media/video",
		"dsl-admin-denied",
		"dsl-legacy-denied",
		"deny-rule",
	} {
		if strings.Contains(afterBody, forbidden) {
			t.Errorf("metrics body contains forbidden request value %q:\n%s", forbidden, afterBody)
		}
	}

	app.stop(t)
}

func TestPolicyMetricsWithoutPolicyStayZeroAndOmitRuleSeries(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, adminAddr))
	app := startRunServer(t, cfgPath, nil)

	_, before := scrapeMetrics(t, adminAddr)
	for sample := range before {
		if strings.HasPrefix(sample, "nauthd_policy_rule_matches_total{") {
			t.Fatalf("no-Policy metrics unexpectedly contain rule match series %q", sample)
		}
	}
	zeroPolicy := map[string]float64{
		`nauthd_policy_evaluations_total{outcome="allow"}`:         0,
		`nauthd_policy_evaluations_total{outcome="deny"}`:          0,
		`nauthd_policy_evaluations_total{outcome="default_allow"}`: 0,
		"nauthd_policy_evaluation_duration_seconds_count":          0,
		"nauthd_policy_evaluation_duration_seconds_sum":            0,
		"nauthd_policy_bandwidth_limited_total":                    0,
		"nauthd_policy_rules":                                      0,
		"nauthd_policy_filter_macros":                              0,
	}
	assertPrometheusSamples(t, before, zeroPolicy)

	if res := requestAuth(t, nil, "GET", app.baseURL+"/open/page", "198.51.100.1", "Mozilla", "Nauthd-URI", "/media/video"); res.status != 200 || res.bandwidthLimit != "" {
		t.Fatalf("no-policy allow request = %+v, want 200 without bandwidth", res)
	}

	_, after := scrapeMetrics(t, adminAddr)
	assertPrometheusSamples(t, after, zeroPolicy)
	if got := prometheusValue(t, after, `nauthd_auth_requests_total{outcome="allow"}`); got != 1 {
		t.Fatalf("auth allow counter = %v, want 1", got)
	}
	for sample := range after {
		if strings.HasPrefix(sample, "nauthd_policy_rule_matches_total{") {
			t.Fatalf("no-Policy metrics unexpectedly contain rule match series %q", sample)
		}
	}

	app.stop(t)
}

func TestPolicyMetricsConcurrentAuthAndScrapes(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, policyObservabilityConfig(adminAddr, "error", "stderr"))
	app := startRunServer(t, cfgPath, nil)

	const (
		workers    = 6
		iterations = 10
	)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				var res authResult
				switch (worker + i) % 3 {
				case 0:
					res = requestAuth(t, nil, "GET", app.baseURL+"/", "198.51.100.1", "Mozilla", "Nauthd-URI", "/media/video")
					if res.status != 200 || res.bandwidthLimit != "102400" {
						t.Errorf("media request = %+v, want allow with bandwidth", res)
						return
					}
				case 1:
					res = requestAuth(t, nil, "GET", app.baseURL+"/", "198.51.100.1", "Mozilla", "Nauthd-URI", "/admin/secret")
					if res.status != 403 || res.rejectReason != "dsl-admin-denied" {
						t.Errorf("admin request = %+v, want deny dsl-admin-denied", res)
						return
					}
				default:
					res = requestAuth(t, nil, "GET", app.baseURL+"/", "198.51.100.1", "Mozilla", "Nauthd-URI", "/nothing")
					if res.status != 200 || res.bandwidthLimit != "" {
						t.Errorf("default allow request = %+v, want 200 without bandwidth", res)
						return
					}
				}
				if res := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics"); res.status != 200 {
					t.Errorf("GET /metrics status = %d, want 200", res.status)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	_, after := scrapeMetrics(t, adminAddr)
	total := float64(workers * iterations)
	assertPrometheusSamples(t, after, map[string]float64{
		`nauthd_policy_evaluations_total{outcome="allow"}`:                              total / 3,
		`nauthd_policy_evaluations_total{outcome="deny"}`:                               total / 3,
		`nauthd_policy_evaluations_total{outcome="default_allow"}`:                      total / 3,
		"nauthd_policy_bandwidth_limited_total":                                         total / 3,
		`nauthd_policy_rule_matches_total{policy_rule="throttle-media",action="allow"}`: total / 3,
		`nauthd_policy_rule_matches_total{policy_rule="deny-admin",action="deny"}`:      total / 3,
	})
	assertHistogramCounts(t, after, "nauthd_policy_evaluation_duration_seconds", total)

	app.stop(t)
}

func TestPolicyObservabilityDoesNotLogPerRequestDecisions(t *testing.T) {
	adminAddr := freeAddr(t)
	logPath := filepath.Join(t.TempDir(), "nauthd.log")
	cfgPath := writeConfig(t, policyObservabilityConfig(adminAddr, "debug", fmt.Sprintf("%q", logPath)))
	app := startRunServer(t, cfgPath, nil)

	requests := []struct {
		uri        string
		ua         string
		wantStatus int
		wantReason string
	}{
		{uri: "/media/SecretUriUnique", ua: "SecretAgentUnique/1.0", wantStatus: 200},
		{uri: "/admin/SecretUriUnique", ua: "SecretAgentUnique/1.0", wantStatus: 403, wantReason: "dsl-admin-denied"},
		{uri: "/legacy/SecretUriUnique", ua: "bad-legacy", wantStatus: 403, wantReason: "dsl-legacy-denied"},
		{uri: "/other/SecretUriUnique", ua: "SecretAgentUnique/1.0", wantStatus: 200},
	}
	for _, tt := range requests {
		res := requestAuth(t, nil, "GET", app.baseURL+"/ignored", "198.51.100.77", tt.ua, "Nauthd-URI", tt.uri)
		if res.status != tt.wantStatus || res.rejectReason != tt.wantReason {
			t.Fatalf("request uri=%q status=%d reason=%q, want %d %q", tt.uri, res.status, res.rejectReason, tt.wantStatus, tt.wantReason)
		}
	}
	for i := 0; i < 5; i++ {
		if res := requestAdmin(t, "GET", "http://"+adminAddr+"/policy"); res.status != 200 {
			t.Fatalf("GET /policy status = %d, want 200", res.status)
		}
		if res := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics"); res.status != 200 {
			t.Fatalf("GET /metrics status = %d, want 200", res.status)
		}
	}

	app.stop(t)

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	logs := string(logData)
	for _, forbidden := range []string{
		"/policy",
		"/metrics",
		"198.51.100.77",
		"SecretAgentUnique/1.0",
		"SecretUriUnique",
		"/media/SecretUriUnique",
		"/admin/SecretUriUnique",
		"dsl-admin-denied",
		"dsl-legacy-denied",
		"deny-admin",
		"throttle-media",
		"legacy-deny",
		`uri prefix "/admin"`,
		`agent keyword "blocked"`,
	} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("logs contain forbidden per-request Policy value %q:\n%s", forbidden, logs)
		}
	}
}
