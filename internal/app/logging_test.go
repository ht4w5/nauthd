package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func parseLogEvents(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("parse log line %q: %v", line, err)
		}
		events = append(events, event)
	}
	return events
}

func findLogEvents(events []map[string]any, message string) []map[string]any {
	var out []map[string]any
	for _, event := range events {
		if event["message"] == message {
			out = append(out, event)
		}
	}
	return out
}

func TestStartupSummaryLogsEffectiveConfigAndShutdown(t *testing.T) {
	adminAddr := freeAddr(t)
	logPath := filepath.Join(t.TempDir(), "nauthd.log")
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
  max_reject_reason_bytes: 1024
log:
  level: info
  output: %q
admin:
  listen: %q
refresh:
  interval: 30s
whitelist:
  cidrs:
    - "10.0.0.0/8"
    - "2001:db8:ffff::/48"
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
policy:
  rules:
    - name: allow-open
      filter: 'uri prefix "/open/"'
      allow: {}
    - name: deny-admin
      filter: 'uri prefix "/admin/"'
      deny:
        reason: "policy-blocked"
`, logPath, adminAddr))
	app := startRunServer(t, cfgPath, nil)
	app.stop(t)

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	events := parseLogEvents(t, string(logData))

	starts := findLogEvents(events, "starting nauthd")
	if len(starts) != 1 {
		t.Fatalf("starting nauthd events = %d, want 1; logs=%s", len(starts), string(logData))
	}
	start := starts[0]
	if start["level"] != "info" {
		t.Errorf("starting nauthd level = %v, want info", start["level"])
	}
	if got := start["listen"]; got != strings.TrimPrefix(app.baseURL, "http://") {
		t.Errorf("listen = %v, want %q", got, strings.TrimPrefix(app.baseURL, "http://"))
	}
	if got := start["admin.listen"]; got != adminAddr {
		t.Errorf("admin.listen = %v, want %q", got, adminAddr)
	}
	if got, ok := start["socket_mode"]; ok {
		t.Errorf("socket_mode = %v present with TCP listen, want omitted", got)
	}
	if got, ok := start["refresh_interval"].(float64); !ok || got != 30000 {
		t.Errorf("refresh_interval = %v (%T), want 30000", start["refresh_interval"], start["refresh_interval"])
	}
	if got, ok := start["sources"].(float64); !ok || got != 1 {
		t.Errorf("sources = %v (%T), want 1", start["sources"], start["sources"])
	}
	if got, ok := start["whitelist_entries"].(float64); !ok || got != 2 {
		t.Errorf("whitelist_entries = %v (%T), want 2", start["whitelist_entries"], start["whitelist_entries"])
	}
	if got, ok := start["max_reject_reason_bytes"].(float64); !ok || got != 1024 {
		t.Errorf("max_reject_reason_bytes = %v (%T), want 1024", start["max_reject_reason_bytes"], start["max_reject_reason_bytes"])
	}
	if got, ok := start["policy_rules"].(float64); !ok || got != 2 {
		t.Errorf("policy_rules = %v (%T), want 2", start["policy_rules"], start["policy_rules"])
	}

	shutdowns := findLogEvents(events, "shutting down")
	if len(shutdowns) != 1 {
		t.Fatalf("shutting down events = %d, want 1; logs=%s", len(shutdowns), string(logData))
	}
	if shutdowns[0]["level"] != "info" {
		t.Errorf("shutting down level = %v, want info", shutdowns[0]["level"])
	}
}

func TestStartupSummaryOmitsAdminWhenDisabled(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "nauthd.log")
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: info
  output: %q
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, logPath))
	app := startRunServer(t, cfgPath, nil)
	app.stop(t)

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	events := parseLogEvents(t, string(logData))
	starts := findLogEvents(events, "starting nauthd")
	if len(starts) != 1 {
		t.Fatalf("starting nauthd events = %d, want 1; logs=%s", len(starts), string(logData))
	}
	if _, ok := starts[0]["admin.listen"]; ok {
		t.Fatalf("admin.listen present while listener disabled: %v", starts[0])
	}
	if got, ok := starts[0]["policy_rules"].(float64); !ok || got != 0 {
		t.Errorf("policy_rules = %v (%T), want 0", starts[0]["policy_rules"], starts[0]["policy_rules"])
	}
}

func TestRefreshLifecycleLogsDebugStartAndInfoSuccess(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.1","reasons":["blocked"]}]}`)
	}))
	t.Cleanup(source.Close)
	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: debug
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 0
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
`, source.URL)
	_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
	waitForLog(t, buf, "ruleset refreshed")

	events := parseLogEvents(t, buf.String())
	starts := findLogEvents(events, "refresh started")
	if len(starts) == 0 {
		t.Fatalf("missing refresh started event; logs=%s", buf.String())
	}
	if starts[0]["level"] != "debug" {
		t.Fatalf("refresh started level = %v, want debug", starts[0]["level"])
	}
	successes := findLogEvents(events, "ruleset refreshed")
	if len(successes) == 0 {
		t.Fatalf("missing ruleset refreshed event; logs=%s", buf.String())
	}
	success := successes[0]
	if success["level"] != "info" {
		t.Errorf("ruleset refreshed level = %v, want info", success["level"])
	}
	if _, ok := success["duration"].(float64); !ok {
		t.Errorf("ruleset refreshed duration = %v (%T), want numeric", success["duration"], success["duration"])
	}
	if got, ok := success["rules"].(float64); !ok || got != 1 {
		t.Errorf("ruleset refreshed rules = %v (%T), want 1", success["rules"], success["rules"])
	}
	if got, ok := success["sources"].(float64); !ok || got != 1 {
		t.Errorf("ruleset refreshed sources = %v (%T), want 1", success["sources"], success["sources"])
	}
}

func TestHTTPSourceFetchAttemptsAndRetriesLogAtDebugAndWarn(t *testing.T) {
	var attempts atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.1","reasons":["recovered"]}]}`)
	}))
	t.Cleanup(source.Close)
	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: debug
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 1
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
`, source.URL)
	_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
	waitForLog(t, buf, "ruleset refreshed")
	events := parseLogEvents(t, buf.String())

	attemptEvents := findLogEvents(events, "source fetch attempt")
	if len(attemptEvents) != 2 {
		t.Fatalf("source fetch attempt events = %d, want 2; logs=%s", len(attemptEvents), buf.String())
	}
	if attemptEvents[0]["level"] != "debug" {
		t.Errorf("attempt event level = %v, want debug", attemptEvents[0]["level"])
	}
	if attemptEvents[0]["source"] != "remote-simple" || attemptEvents[0]["attempt"] != float64(1) ||
		attemptEvents[0]["max_attempts"] != float64(2) || attemptEvents[0]["status"] != float64(503) {
		t.Errorf("first attempt fields = %v", attemptEvents[0])
	}
	if _, ok := attemptEvents[0]["duration"].(float64); !ok {
		t.Errorf("first attempt duration = %v, want numeric", attemptEvents[0]["duration"])
	}
	if _, ok := attemptEvents[0]["error"].(string); !ok {
		t.Errorf("first attempt error = %v, want string", attemptEvents[0]["error"])
	}
	if attemptEvents[1]["source"] != "remote-simple" || attemptEvents[1]["attempt"] != float64(2) ||
		attemptEvents[1]["status"] != float64(200) {
		t.Errorf("second attempt fields = %v", attemptEvents[1])
	}
	if _, hasError := attemptEvents[1]["error"]; hasError {
		t.Errorf("second attempt unexpectedly has error: %v", attemptEvents[1])
	}

	retryEvents := findLogEvents(events, "source fetch retry scheduled")
	if len(retryEvents) != 1 {
		t.Fatalf("source fetch retry events = %d, want 1; logs=%s", len(retryEvents), buf.String())
	}
	retry := retryEvents[0]
	if retry["level"] != "warn" {
		t.Errorf("retry level = %v, want warn", retry["level"])
	}
	if retry["source"] != "remote-simple" || retry["attempt"] != float64(1) ||
		retry["max_attempts"] != float64(2) || retry["status"] != float64(503) {
		t.Errorf("retry fields = %v", retry)
	}
	if got, ok := retry["backoff"].(float64); !ok || got != 200 {
		t.Errorf("retry backoff = %v (%T), want 200", retry["backoff"], retry["backoff"])
	}
	if _, ok := retry["error"].(string); !ok {
		t.Errorf("retry error = %v, want string", retry["error"])
	}
}

func TestRefreshFailureLogsErrorDurationAndSourceName(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(source.Close)
	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: debug
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 0
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
`, source.URL)
	_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
	waitForLog(t, buf, "refresh failed; keeping previous ruleset")
	events := parseLogEvents(t, buf.String())

	failures := findLogEvents(events, "refresh failed; keeping previous ruleset")
	if len(failures) != 1 {
		t.Fatalf("refresh failed events = %d, want 1; logs=%s", len(failures), buf.String())
	}
	failure := failures[0]
	if failure["level"] != "error" {
		t.Errorf("refresh failure level = %v, want error", failure["level"])
	}
	if _, ok := failure["duration"].(float64); !ok {
		t.Errorf("refresh failure duration = %v, want numeric", failure["duration"])
	}
	errText, _ := failure["error"].(string)
	if !strings.Contains(errText, `source "remote-simple"`) {
		t.Errorf("refresh failure error = %q, want wrapped source name", errText)
	}
	if failure["source"] != "remote-simple" {
		t.Errorf("refresh failure source = %v, want remote-simple", failure["source"])
	}
}

func TestLoggingRedactsSourceURLUserinfoPathAndQuery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	rawURL := fmt.Sprintf("http://source-user:source-pass@%s/path-secret?token=query-secret", addr)
	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: debug
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 500ms
    retries: 0
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
`, rawURL)
	_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
	waitForLog(t, buf, "refresh failed; keeping previous ruleset")
	logs := buf.String()
	for _, forbidden := range []string{
		rawURL,
		"source-user",
		"source-pass",
		"path-secret",
		"query-secret",
		"/path-secret",
	} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs leak sensitive source URL data %q: %s", forbidden, logs)
		}
	}
	if !strings.Contains(logs, `source \"remote-simple\"`) {
		t.Fatalf("logs miss wrapped source name: %s", logs)
	}
	if !strings.Contains(logs, "http://"+addr) {
		t.Fatalf("logs miss sanitized scheme+host %q: %s", "http://"+addr, logs)
	}
}

func TestLoggingOmitsPerRequestDecisionsAndRawUserAgent(t *testing.T) {
	const sensitiveUA = "SensitiveBot/9.9 (secret-client)"
	cfgYAML := `
server:
  listen: "127.0.0.1:0"
log:
  level: debug
  output: stderr
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`
	srv, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
	waitForLog(t, buf, "ruleset refreshed")
	if res := requestAuth(t, nil, "GET", srv.URL+"/secret-request-path", "198.51.100.1", sensitiveUA); res.status != 200 {
		t.Fatalf("allow request status = %d, want 200", res.status)
	}
	if res := requestAuth(t, nil, "GET", srv.URL+"/secret-request-path", "203.0.113.1", sensitiveUA); res.status != 403 {
		t.Fatalf("deny request status = %d, want 403", res.status)
	}
	logs := buf.String()
	for _, forbidden := range []string{
		sensitiveUA,
		"198.51.100.1",
		"203.0.113.1",
		"secret-request-path",
		"Nauthd-User-Agent",
		"source fetch attempt",
		"source fetch retry scheduled",
	} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs contain per-request or sensitive client data %q: %s", forbidden, logs)
		}
	}
}

func TestSkippedMalformedRuleWarningsStayAtWarnWithSourceAndCounts(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{
		  "findings": [
		    {"target": "not-an-ip", "reasons": ["bad"]},
		    {"target": "203.0.113.1", "reasons": ["good"]}
		  ]
		}`)
	}))
	t.Cleanup(source.Close)
	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: debug
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 0
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
`, source.URL)
	_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
	waitForLog(t, buf, "skipped malformed source rules")
	events := parseLogEvents(t, buf.String())

	var summary map[string]any
	for _, event := range findLogEvents(events, "skipped malformed source rules") {
		summary = event
	}
	if summary == nil {
		t.Fatalf("missing skipped summary event; logs=%s", buf.String())
	}
	if summary["level"] != "warn" || summary["source"] != "remote-simple" ||
		summary["skipped"] != float64(1) || summary["rules"] != float64(1) {
		t.Errorf("skipped summary event = %v", summary)
	}
	var warning map[string]any
	for _, event := range events {
		if msg, _ := event["message"].(string); strings.Contains(msg, "findings[0]") {
			warning = event
		}
	}
	if warning == nil {
		t.Fatalf("missing per-entry warning event; logs=%s", buf.String())
	}
	if warning["level"] != "warn" || warning["source"] != "remote-simple" {
		t.Errorf("warning event = %v, want level warn with source", warning)
	}
}
