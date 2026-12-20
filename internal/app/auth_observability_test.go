package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func authObservabilityConfig(adminAddr, logLevel, logOutput string) string {
	return fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: %s
  output: %s
admin:
  listen: %q
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, logLevel, logOutput, adminAddr)
}

func parsePrometheusText(t *testing.T, body string) map[string]float64 {
	t.Helper()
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
				t.Fatalf("parse nauthd sample %q: %v", line, err)
			}
			continue
		}
		samples[name] = value
	}
	return samples
}

func prometheusValue(t *testing.T, samples map[string]float64, name string) float64 {
	t.Helper()
	value, ok := samples[name]
	if !ok {
		t.Fatalf("metrics missing sample %q", name)
	}
	return value
}

func scrapeMetrics(t *testing.T, adminAddr string) (string, map[string]float64) {
	t.Helper()
	res := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics")
	if res.status != 200 {
		t.Fatalf("GET /metrics status = %d, want 200; body=%q", res.status, res.body)
	}
	return res.body, parsePrometheusText(t, res.body)
}

func TestRunMetricsReportAuthOutcomesAndLatency(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, authObservabilityConfig(adminAddr, "error", `"stderr"`))
	app := startRunServer(t, cfgPath, nil)

	beforeBody, before := scrapeMetrics(t, adminAddr)
	for _, outcome := range []string{"allow", "deny", "invalid_identity"} {
		if got := prometheusValue(t, before, fmt.Sprintf(`nauthd_auth_requests_total{outcome="%s"}`, outcome)); got != 0 {
			t.Fatalf("initial outcome %q counter = %v, want 0; body:\n%s", outcome, got, beforeBody)
		}
	}
	if got := prometheusValue(t, before, "nauthd_auth_request_duration_seconds_count"); got != 0 {
		t.Fatalf("initial duration _count = %v, want 0; body:\n%s", got, beforeBody)
	}
	if got := prometheusValue(t, before, "nauthd_auth_request_duration_seconds_sum"); got != 0 {
		t.Fatalf("initial duration _sum = %v, want 0; body:\n%s", got, beforeBody)
	}

	// Allow, deny, and one request for each invalid Client identity category.
	validRequests := []struct {
		name       string
		path       string
		ip         string
		ua         string
		wantStatus int
		wantReason string
	}{
		{name: "allow", path: "/allow-secret-path", ip: "198.51.100.7", ua: "AllowAgentUnique/1.0", wantStatus: 200},
		{name: "deny", path: "/deny-secret-path", ip: "203.0.113.42", ua: "DenyAgentUnique/1.0", wantStatus: 403, wantReason: "static-cidr-block"},
	}
	for _, tt := range validRequests {
		res := requestAuth(t, nil, "GET", app.baseURL+tt.path, tt.ip, tt.ua)
		if res.status != tt.wantStatus {
			t.Fatalf("%s status = %d, want %d", tt.name, res.status, tt.wantStatus)
		}
		if tt.wantStatus == 403 {
			if res.rejectReason != tt.wantReason {
				t.Fatalf("%s reject reason = %q, want %q", tt.name, res.rejectReason, tt.wantReason)
			}
		} else if res.rejectReason != "" || len(res.reasonValues) != 0 {
			t.Fatalf("%s allowed response has reject reason %v", tt.name, res.reasonValues)
		}
		if res.body != "" {
			t.Fatalf("%s body = %q, want empty", tt.name, res.body)
		}
	}

	invalidRequests := []struct {
		name    string
		ip      string
		ua      string
		headers []string
	}{
		{name: "missing", ip: "", ua: "MissingAgentUnique/1.0"},
		{name: "blank", ip: "   \t", ua: "BlankAgentUnique/1.0"},
		{name: "malformed", ip: "not-an-ip-sensitive-value", ua: "MalformedAgentUnique/1.0"},
		{name: "zone", ip: "fe80::1%eth0", ua: "ZoneAgentUnique/1.0"},
		{
			name:    "multiple",
			ip:      "",
			ua:      "MultipleAgentUnique/1.0",
			headers: []string{"Nauthd-Real-IP", "198.51.100.201", "Nauthd-Real-IP", "198.51.100.202"},
		},
	}
	for _, tt := range invalidRequests {
		res := requestAuth(t, nil, "GET", app.baseURL+"/invalid-secret-path", tt.ip, tt.ua, tt.headers...)
		if res.status != 200 {
			t.Fatalf("%s status = %d, want allow 200", tt.name, res.status)
		}
		if res.rejectReason != "" || len(res.reasonValues) != 0 {
			t.Fatalf("%s allowed response has Reject reason %v", tt.name, res.reasonValues)
		}
		if res.body != "" {
			t.Fatalf("%s body = %q, want empty", tt.name, res.body)
		}
	}

	afterBody, after := scrapeMetrics(t, adminAddr)
	wantCounts := map[string]float64{
		`nauthd_auth_requests_total{outcome="allow"}`:            1,
		`nauthd_auth_requests_total{outcome="deny"}`:             1,
		`nauthd_auth_requests_total{outcome="invalid_identity"}`: 5,
	}
	for sample, want := range wantCounts {
		got := prometheusValue(t, after, sample)
		if got != want {
			t.Errorf("%s = %v, want %v", sample, got, want)
		}
	}

	const totalRequests = 7
	beforeCount := prometheusValue(t, before, "nauthd_auth_request_duration_seconds_count")
	afterCount := prometheusValue(t, after, "nauthd_auth_request_duration_seconds_count")
	if afterCount-beforeCount != totalRequests {
		t.Errorf("duration _count delta = %v, want %d", afterCount-beforeCount, totalRequests)
	}
	beforeSum := prometheusValue(t, before, "nauthd_auth_request_duration_seconds_sum")
	afterSum := prometheusValue(t, after, "nauthd_auth_request_duration_seconds_sum")
	if afterSum < beforeSum {
		t.Errorf("duration _sum decreased from %v to %v", beforeSum, afterSum)
	}
	if afterSum <= 0 {
		t.Errorf("duration _sum = %v, want > 0 after requests", afterSum)
	}

	buckets := []string{"0.0001", "0.00025", "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2", "+Inf"}
	prevBucket := 0.0
	for _, le := range buckets {
		sample := fmt.Sprintf(`nauthd_auth_request_duration_seconds_bucket{le="%s"}`, le)
		count := prometheusValue(t, after, sample)
		if count < prevBucket {
			t.Errorf("%s = %v, want nondecreasing cumulative bucket (previous %v)", sample, count, prevBucket)
		}
		prevBucket = count
	}
	if inf := prometheusValue(t, after, `nauthd_auth_request_duration_seconds_bucket{le="+Inf"}`); inf != afterCount {
		t.Errorf("+Inf bucket = %v, want _count %v", inf, afterCount)
	}

	for _, want := range []string{
		"# HELP nauthd_auth_requests_total\n",
		"# TYPE nauthd_auth_requests_total counter\n",
		"# HELP nauthd_auth_request_duration_seconds\n",
		"# TYPE nauthd_auth_request_duration_seconds histogram\n",
	} {
		if !strings.Contains(afterBody, want) {
			t.Errorf("metrics missing metadata %q:\n%s", want, afterBody)
		}
	}
	for _, line := range strings.Split(afterBody, "\n") {
		if strings.HasPrefix(line, "nauthd_auth_request_duration_seconds") && strings.Contains(line, "outcome=") {
			t.Errorf("duration histogram must be unlabeled, got line %q", line)
		}
	}
	for _, forbidden := range []string{
		"198.51.100.7",
		"203.0.113.42",
		"not-an-ip-sensitive-value",
		"fe80::1%eth0",
		"198.51.100.201",
		"198.51.100.202",
		"AllowAgentUnique/1.0",
		"DenyAgentUnique/1.0",
		"static-cidr-block",
		"allow-secret-path",
		"deny-secret-path",
		"invalid-secret-path",
	} {
		if strings.Contains(afterBody, forbidden) {
			t.Errorf("metrics body contains forbidden request value %q:\n%s", forbidden, afterBody)
		}
	}

	app.stop(t)
}

func TestRunLogsInvalidIdentityWarningsWithoutRawValuesOrDecisions(t *testing.T) {
	adminAddr := freeAddr(t)
	logPath := filepath.Join(t.TempDir(), "nauthd.log")
	cfgPath := writeConfig(t, authObservabilityConfig(adminAddr, "debug", fmt.Sprintf("%q", logPath)))
	app := startRunServer(t, cfgPath, nil)

	allow := requestAuth(t, nil, "GET", app.baseURL+"/allow-secret-path", "198.51.100.77", "AllowedAgentUnique/1.0")
	if allow.status != 200 {
		t.Fatalf("allow status = %d, want 200", allow.status)
	}
	deny := requestAuth(t, nil, "GET", app.baseURL+"/deny-secret-path", "203.0.113.42", "DeniedAgentUnique/1.0")
	if deny.status != 403 || deny.rejectReason != "static-cidr-block" {
		t.Fatalf("deny status=%d reason=%q, want 403 static-cidr-block", deny.status, deny.rejectReason)
	}

	invalidRequests := []struct {
		name    string
		ip      string
		ua      string
		headers []string
	}{
		{name: "missing", ip: "", ua: "MissingAgentUnique/1.0"},
		{name: "blank", ip: "   \t", ua: "BlankAgentUnique/1.0"},
		{name: "malformed", ip: "not-an-ip-sensitive-value", ua: "MalformedAgentUnique/1.0"},
		{name: "zone", ip: "fe80::1%eth0", ua: "ZoneAgentUnique/1.0"},
		{
			name:    "multiple",
			ip:      "",
			ua:      "MultipleAgentUnique/1.0",
			headers: []string{"Nauthd-Real-IP", "   ", "Nauthd-Real-IP", "not-an-ip-sensitive-value"},
		},
	}
	for _, tt := range invalidRequests {
		res := requestAuth(t, nil, "GET", app.baseURL+"/invalid-secret-path", tt.ip, tt.ua, tt.headers...)
		if res.status != 200 {
			t.Fatalf("%s status = %d, want allow 200", tt.name, res.status)
		}
		if res.rejectReason != "" || len(res.reasonValues) != 0 || res.body != "" {
			t.Fatalf("%s invalid identity response = %+v, want allow with empty body and no Reject reason", tt.name, res)
		}
	}

	if res := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics"); res.status != 200 {
		t.Fatalf("GET /metrics status = %d, want 200", res.status)
	}

	app.stop(t)

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	logs := string(logData)

	var warnCategories []string
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("parse log line %q: %v", line, err)
		}
		if entry["level"] == "warn" {
			if entry["message"] != "invalid client identity" {
				t.Fatalf("unexpected warn log entry: %v", entry)
			}
			category, _ := entry["category"].(string)
			warnCategories = append(warnCategories, category)
		}
	}
	sort.Strings(warnCategories)
	if got := strings.Join(warnCategories, ","); got != "malformed,missing,missing,multiple,zone" {
		t.Fatalf("warn categories = %q, want malformed,missing,missing,multiple,zone; logs=%q", got, logs)
	}

	for _, forbidden := range []string{
		"198.51.100.77",
		"203.0.113.42",
		"198.51.100.201",
		"198.51.100.202",
		"not-an-ip-sensitive-value",
		"fe80::1%eth0",
		"AllowedAgentUnique/1.0",
		"DeniedAgentUnique/1.0",
		"MissingAgentUnique/1.0",
		"MalformedAgentUnique/1.0",
		"ZoneAgentUnique/1.0",
		"MultipleAgentUnique/1.0",
		"static-cidr-block",
		"allow-secret-path",
		"deny-secret-path",
		"invalid-secret-path",
	} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("logs contain forbidden request value %q:\n%s", forbidden, logs)
		}
	}
}

func TestConcurrentAuthRequestsUpdateMetricsForAllOutcomes(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, authObservabilityConfig(adminAddr, "error", `"stderr"`))
	app := startRunServer(t, cfgPath, nil)

	_, before := scrapeMetrics(t, adminAddr)
	beforeCount := prometheusValue(t, before, "nauthd_auth_request_duration_seconds_count")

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
				switch (worker + i) % 3 {
				case 0:
					res := requestAuth(t, nil, "GET", app.baseURL+"/", "198.51.100.7", "")
					if res.status != 200 || res.rejectReason != "" || res.body != "" {
						t.Errorf("allow request result = %+v, want allow", res)
						return
					}
				case 1:
					res := requestAuth(t, nil, "GET", app.baseURL+"/", "203.0.113.42", "")
					if res.status != 403 || res.rejectReason != "static-cidr-block" {
						t.Errorf("deny request result = %+v, want deny static-cidr-block", res)
						return
					}
				default:
					res := requestAuth(t, nil, "GET", app.baseURL+"/", "not-an-ip-concurrent", "")
					if res.status != 200 || res.rejectReason != "" || res.body != "" {
						t.Errorf("invalid identity request result = %+v, want allow", res)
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
	for sample, want := range map[string]float64{
		`nauthd_auth_requests_total{outcome="allow"}`:            workers * iterations / 3,
		`nauthd_auth_requests_total{outcome="deny"}`:             workers * iterations / 3,
		`nauthd_auth_requests_total{outcome="invalid_identity"}`: workers * iterations / 3,
	} {
		if got := prometheusValue(t, after, sample); got != want {
			t.Errorf("%s = %v, want %v", sample, got, want)
		}
	}
	afterCount := prometheusValue(t, after, "nauthd_auth_request_duration_seconds_count")
	if afterCount-beforeCount != workers*iterations {
		t.Errorf("duration _count delta = %v, want %d", afterCount-beforeCount, workers*iterations)
	}

	app.stop(t)
}
