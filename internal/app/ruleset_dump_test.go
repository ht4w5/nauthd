package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type dumpRule struct {
	Kind    string   `json:"kind"`
	Target  string   `json:"target"`
	Reasons []string `json:"reasons"`
}

type dumpResponse struct {
	Rules                []dumpRule `json:"rules"`
	Whitelist            []string   `json:"whitelist"`
	MaxRejectReasonBytes int        `json:"max_reject_reason_bytes"`
}

func decodeDump(t *testing.T, res adminResult) dumpResponse {
	t.Helper()
	dec := json.NewDecoder(bytes.NewBufferString(res.body))
	dec.DisallowUnknownFields()
	var got dumpResponse
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("decode /ruleset body %q: %v", res.body, err)
	}
	if dec.More() {
		t.Fatalf("decode /ruleset body %q: trailing JSON", res.body)
	}
	return got
}

func TestAdminRulesetDumpCanonicalJSONSchemaAndOrder(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
  max_reject_reason_bytes: 1024
log:
  level: error
  output: stderr
admin:
  listen: %q
whitelist:
  cidrs:
    - "2001:db8::1/64"
    - "10.1.2.3/8"
    - "::ffff:192.0.2.99/120"
    - "10.0.0.0/8"
sources:
  - name: source-a
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "zeta"
      - cidr: "203.0.113.0/25"
        reason: "narrow"
      - cidr: "2001:db8::/32"
        reason: "v6-a"
      - user_agent: "SharedBot/1.0"
        reason: "z"
      - user_agent: "AnotherBot/1.0"
        reason: "alpha"
  - name: source-b
    type: inline
    entries:
      - cidr: "203.0.113.7/24"
        reason: "alpha"
      - cidr: "203.0.113.5/32"
        reason: "b"
      - cidr: "::ffff:198.51.100.99/120"
        reason: "mapped"
      - cidr: "203.0.113.5/32"
        reason: "a"
      - cidr: "2001:db8:1::/48"
        reason: "v6-b"
      - user_agent: "SharedBot/1.0"
        reason: "a"
      - user_agent: "SharedBot/1.0"
        reason: "a"
      - user_agent: "zebra/1.0"
        reason: "ua-z"
`, adminAddr))
	app := startRunServer(t, cfgPath, nil)
	t.Cleanup(func() { app.stop(t) })

	res := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
	if res.status != 200 {
		t.Fatalf("GET /ruleset status = %d, want 200; body=%q", res.status, res.body)
	}
	if res.contentType != "application/json" {
		t.Fatalf("GET /ruleset Content-Type = %q, want application/json", res.contentType)
	}
	got := decodeDump(t, res)
	want := dumpResponse{
		Rules: []dumpRule{
			{Kind: "cidr", Target: "198.51.100.0/24", Reasons: []string{"mapped"}},
			{Kind: "cidr", Target: "203.0.113.0/24", Reasons: []string{"alpha", "zeta"}},
			{Kind: "cidr", Target: "203.0.113.0/25", Reasons: []string{"narrow"}},
			{Kind: "cidr", Target: "203.0.113.5/32", Reasons: []string{"a", "b"}},
			{Kind: "cidr", Target: "2001:db8::/32", Reasons: []string{"v6-a"}},
			{Kind: "cidr", Target: "2001:db8:1::/48", Reasons: []string{"v6-b"}},
			{Kind: "user_agent", Target: "AnotherBot/1.0", Reasons: []string{"alpha"}},
			{Kind: "user_agent", Target: "SharedBot/1.0", Reasons: []string{"a", "z"}},
			{Kind: "user_agent", Target: "zebra/1.0", Reasons: []string{"ua-z"}},
		},
		Whitelist:            []string{"10.0.0.0/8", "192.0.2.0/24", "2001:db8::/64"},
		MaxRejectReasonBytes: 1024,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GET /ruleset body = %#v, want %#v", got, want)
	}
	for _, leak := range []string{"source-a", "source-b", "provenance", "generation", "timestamp"} {
		if strings.Contains(res.body, leak) {
			t.Fatalf("GET /ruleset body leaks %q: %s", leak, res.body)
		}
	}

	t.Run("query string returns same unfiltered snapshot", func(t *testing.T) {
		queryRes := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset?kind=cidr&target=203.0.113.0/24")
		if queryRes.status != 200 || queryRes.body != res.body {
			t.Fatalf("GET /ruleset with query = status %d body %q, want identical 200 body", queryRes.status, queryRes.body)
		}
	})

	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"} {
		t.Run("method "+method, func(t *testing.T) {
			methodRes := requestAdmin(t, method, "http://"+adminAddr+"/ruleset")
			if methodRes.status != 405 {
				t.Fatalf("%s /ruleset status = %d, want 405; body=%q", method, methodRes.status, methodRes.body)
			}
			if methodRes.allow != "GET" {
				t.Fatalf("%s /ruleset Allow = %q, want GET", method, methodRes.allow)
			}
		})
	}
	for _, path := range []string{"/", "/unknown", "/ruleset/", "/ruleset/extra"} {
		t.Run("path "+path, func(t *testing.T) {
			pathRes := requestAdmin(t, "GET", "http://"+adminAddr+path)
			if pathRes.status != 404 {
				t.Fatalf("GET %s status = %d, want 404; body=%q", path, pathRes.status, pathRes.body)
			}
		})
	}

	metricsRes := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics")
	if metricsRes.status != 200 || !strings.HasPrefix(metricsRes.contentType, "text/plain") {
		t.Fatalf("GET /metrics status=%d contentType=%q, want 200 text/plain", metricsRes.status, metricsRes.contentType)
	}
}

func waitForDump(t *testing.T, adminAddr string, want dumpResponse) dumpResponse {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last dumpResponse
	lastBody := ""
	for {
		res := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
		if res.status == 200 {
			lastBody = res.body
			if err := json.Unmarshal([]byte(res.body), &last); err == nil && reflect.DeepEqual(last, want) {
				return last
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET /ruleset did not reach expected snapshot; last status=%d body=%q want=%#v", res.status, lastBody, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAdminRulesetDumpReflectsInitialSuccessfulAndFailedRefresh(t *testing.T) {
	const payloadA = `{"findings":[{"target":"192.0.2.0/24","reasons":["remote-overlap"]},{"target":"203.0.113.0/24","reasons":["remote-a"]}],"findings_ua":[{"target":"RemoteBot/1.0","reasons":["ua-a"]}]}`
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var requests atomic.Int32
	var failed atomic.Int32
	var failMode atomic.Bool
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if requests.Add(1) == 1 {
			close(firstStarted)
			select {
			case <-releaseFirst:
			case <-r.Context().Done():
				return
			}
		}
		if failMode.Load() {
			failed.Add(1)
			w.WriteHeader(stdhttp.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, payloadA)
	}))
	t.Cleanup(source.Close)

	adminAddr := freeAddr(t)
	logPath := filepath.Join(t.TempDir(), "nauthd.log")
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
  max_reject_reason_bytes: 2048
log:
  level: error
  output: %q
admin:
  listen: %q
whitelist:
  cidrs:
    - "10.0.0.0/8"
refresh:
  interval: 30ms
  http:
    timeout: 5s
    retries: 0
sources:
  - name: inline-source
    type: inline
    entries:
      - cidr: "192.0.2.0/24"
        reason: "inline-block"
      - user_agent: "InlineBot/1.0"
        reason: "inline-ua"
  - name: remote-source
    type: http
    format: simple
    url: %q
`, logPath, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	select {
	case <-firstStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP source was never fetched for the initial Refresh")
	}
	initialWant := dumpResponse{
		Rules: []dumpRule{
			{Kind: "cidr", Target: "192.0.2.0/24", Reasons: []string{"inline-block"}},
			{Kind: "user_agent", Target: "InlineBot/1.0", Reasons: []string{"inline-ua"}},
		},
		Whitelist:            []string{"10.0.0.0/8"},
		MaxRejectReasonBytes: 2048,
	}
	initialRes := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
	if initialRes.status != 200 {
		t.Fatalf("initial GET /ruleset status = %d, want 200; body=%q", initialRes.status, initialRes.body)
	}
	if got := decodeDump(t, initialRes); !reflect.DeepEqual(got, initialWant) {
		t.Fatalf("initial GET /ruleset = %#v, want %#v", got, initialWant)
	}

	close(releaseFirst)
	refreshedWant := dumpResponse{
		Rules: []dumpRule{
			{Kind: "cidr", Target: "192.0.2.0/24", Reasons: []string{"inline-block", "remote-overlap"}},
			{Kind: "cidr", Target: "203.0.113.0/24", Reasons: []string{"remote-a"}},
			{Kind: "user_agent", Target: "InlineBot/1.0", Reasons: []string{"inline-ua"}},
			{Kind: "user_agent", Target: "RemoteBot/1.0", Reasons: []string{"ua-a"}},
		},
		Whitelist:            []string{"10.0.0.0/8"},
		MaxRejectReasonBytes: 2048,
	}
	waitForDump(t, adminAddr, refreshedWant)

	failMode.Store(true)
	deadline := time.Now().Add(3 * time.Second)
	for failed.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("failed Refresh attempts = %d, want at least 2", failed.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	lastGoodRes := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
	if lastGoodRes.status != 200 {
		t.Fatalf("last-good GET /ruleset status = %d, want 200; body=%q", lastGoodRes.status, lastGoodRes.body)
	}
	if got := decodeDump(t, lastGoodRes); !reflect.DeepEqual(got, refreshedWant) {
		t.Fatalf("last-good GET /ruleset after failed Refresh = %#v, want %#v", got, refreshedWant)
	}

	app.stop(t)
}

func TestAdminRulesetDumpEmptyListsSerializeAsArrays(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `{"findings":[]}`)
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
    timeout: 5s
    retries: 0
sources:
  - name: remote-source
    type: http
    format: simple
    url: %q
`, adminAddr, source.URL))
	app := startRunServer(t, cfgPath, nil)

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP source was never fetched")
	}
	res := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
	if res.status != 200 {
		t.Fatalf("GET /ruleset status = %d, want 200; body=%q", res.status, res.body)
	}
	if res.contentType != "application/json" {
		t.Fatalf("GET /ruleset Content-Type = %q, want application/json", res.contentType)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(res.body), &raw); err != nil {
		t.Fatalf("decode /ruleset body %q: %v", res.body, err)
	}
	if got := string(raw["rules"]); got != "[]" {
		t.Fatalf("rules JSON = %q, want []", got)
	}
	if got := string(raw["whitelist"]); got != "[]" {
		t.Fatalf("whitelist JSON = %q, want []", got)
	}
	if strings.Contains(res.body, "null") {
		t.Fatalf("GET /ruleset body contains null: %s", res.body)
	}

	close(release)
	app.stop(t)
}

func dumpPayloadAndExpected(t *testing.T, label string) (payload string, want dumpResponse) {
	t.Helper()
	findings := make([]map[string]any, 0, 40)
	findingsUA := make([]map[string]any, 0, 20)
	want = dumpResponse{
		Whitelist:            []string{"10.0.0.0/8"},
		MaxRejectReasonBytes: 2048,
	}
	for i := 0; i < 40; i++ {
		target := fmt.Sprintf("198.51.%d.0/24", i)
		reason := fmt.Sprintf("%s-cidr-%02d", label, i)
		findings = append(findings, map[string]any{"target": target, "reasons": []string{reason}})
		want.Rules = append(want.Rules, dumpRule{Kind: "cidr", Target: target, Reasons: []string{reason}})
	}
	for i := 0; i < 20; i++ {
		target := fmt.Sprintf("%sBot-%02d/1.0", label, i)
		reason := fmt.Sprintf("%s-ua-%02d", label, i)
		findingsUA = append(findingsUA, map[string]any{"target": target, "reasons": []string{reason}})
		want.Rules = append(want.Rules, dumpRule{Kind: "user_agent", Target: target, Reasons: []string{reason}})
	}
	raw, err := json.Marshal(map[string]any{"findings": findings, "findings_ua": findingsUA})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return string(raw), want
}

func TestAdminRulesetDumpConcurrentRefreshSwapsAreCoherent(t *testing.T) {
	payloadA, wantA := dumpPayloadAndExpected(t, "alpha")
	payloadB, wantB := dumpPayloadAndExpected(t, "bravo")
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

	deadline := time.Now().Add(3 * time.Second)
	for {
		res := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
		var got dumpResponse
		if res.status == 200 && json.Unmarshal([]byte(res.body), &got) == nil &&
			(reflect.DeepEqual(got, wantA) || reflect.DeepEqual(got, wantB)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Ruleset never reached an expected snapshot; last status=%d body=%q", res.status, res.body)
		}
		time.Sleep(5 * time.Millisecond)
	}

	const workers = 8
	const iterations = 40
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				res := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset")
				if res.status != 200 || res.contentType != "application/json" {
					errCh <- fmt.Errorf("GET /ruleset status=%d contentType=%q, want 200 application/json", res.status, res.contentType)
					return
				}
				var got dumpResponse
				if err := json.Unmarshal([]byte(res.body), &got); err != nil {
					errCh <- fmt.Errorf("decode /ruleset body: %w", err)
					return
				}
				if !reflect.DeepEqual(got, wantA) && !reflect.DeepEqual(got, wantB) {
					errCh <- fmt.Errorf("response mixed or incomplete Ruleset snapshot: %#v", got)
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

func TestAdminRulesetDumpDoesNotLogPerRequest(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "nauthd.log")
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: debug
  output: %q
admin:
  listen: %q
refresh:
  interval: 1h
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, logPath, adminAddr))
	app := startRunServer(t, cfgPath, nil)
	for i := 0; i < 10; i++ {
		if res := requestAdmin(t, "GET", "http://"+adminAddr+"/ruleset"); res.status != 200 {
			t.Fatalf("GET /ruleset status = %d, want 200", res.status)
		}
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
	for _, path := range []string{"/ruleset", "/policy", "/metrics"} {
		if strings.Contains(logs, path) {
			t.Fatalf("admin request logging noise for %s found in logs: %q", path, logs)
		}
	}
}
