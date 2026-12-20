package main

import (
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func httpBandageConfig(url string, interval time.Duration, sourceExtra string) string {
	return fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: %s
  http:
    timeout: 2s
    retries: 0
sources:
  - name: remote-bandage
    type: http
    format: bandage-v0
    url: %q
%s`, interval, url, sourceExtra)
}

func TestHTTPBandageV0SourceDecisionsAndReasonResolution(t *testing.T) {
	payload := `{
	  "version": 0,
	  "generated_at": "2026-12-20T12:38:51Z",
	  "reports": [
	    {
	      "rule": "large-file-replay",
	      "chain": "large-file",
	      "reason": "bandage-reject",
	      "target": "203.0.113.0/24",
	      "created_at": "2026-12-20T11:15:49Z",
	      "updated_at": "2026-12-20T11:15:49Z",
	      "expires_at": "2027-01-19T11:15:49Z",
	      "tracker": {"track": "replay", "value": 2.1},
	      "sample": {"remote_addr": "203.0.113.26", "agent": "Fixture"},
	      "penalty": {"action": "reject"}
	    },
	    {
	      "rule": "expired",
	      "chain": "main",
	      "reason": "expired-deny",
	      "target": "198.51.100.8",
	      "created_at": "2026-12-20T11:15:49Z",
	      "updated_at": "2026-12-20T11:15:49Z",
	      "expires_at": "2000-01-01T00:00:00Z",
	      "tracker": {},
	      "sample": {},
	      "penalty": {"action": "reject"}
	    },
	    {
	      "rule": "no-expiry",
	      "chain": "main",
	      "reason": "no-expiry-deny",
	      "target": "2001:db8::1",
	      "created_at": "2026-12-20T11:15:49Z",
	      "updated_at": "2026-12-20T11:15:49Z",
	      "expires_at": null,
	      "tracker": {},
	      "sample": {},
	      "penalty": {"action": "reject"}
	    },
	    {
	      "rule": "drop-rule",
	      "chain": "main",
	      "reason": "drop-reason",
	      "target": "192.0.2.1/32",
	      "created_at": "2026-12-20T11:15:49Z",
	      "expires_at": null,
	      "tracker": {},
	      "sample": {},
	      "penalty": {"action": "drop"}
	    },
	    {
	      "rule": "limit-rule",
	      "chain": "main",
	      "reason": "limit-reason",
	      "target": "192.0.2.2/32",
	      "created_at": "2026-12-20T11:15:49Z",
	      "expires_at": null,
	      "tracker": {},
	      "sample": {},
	      "penalty": {"action": "limit-bandwidth", "rate": 1000000}
	    },
	    {
	      "reason": "valid.reason",
	      "target": "198.51.100.10/32",
	      "penalty": {"action": "reject"}
	    },
	    {
	      "reason": "Bad Reason",
	      "target": "198.51.100.11/32",
	      "penalty": {"action": "reject"}
	    },
	    {
	      "reason": "bad:reason",
	      "target": "198.51.100.12/32",
	      "penalty": {"action": "reject"}
	    },
	    {
	      "target": "198.51.100.13/32",
	      "penalty": {"action": "reject"}
	    },
	    {
	      "reason": null,
	      "target": "198.51.100.14/32",
	      "penalty": {"action": "reject"}
	    },
	    {
	      "reason": "",
	      "target": "198.51.100.15/32",
	      "penalty": {"action": "reject"}
	    }
	  ]
	}`
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(source.Close)

	cfgYAML := httpBandageConfig(source.URL, time.Hour, `    reason_regex: "^[a-z0-9.-]+$"
    reason_fallback: "bandage-fallback"
`)
	srv := startSeam(t, loadConfig(t, cfgYAML))
	waitForDecision(t, srv, "203.0.113.42", "", 403, "bandage-reject")

	tests := []struct {
		name       string
		ip         string
		ua         string
		wantStatus int
		wantReason string
	}{
		{name: "reject CIDR denies", ip: "203.0.113.42", wantStatus: 403, wantReason: "bandage-reject"},
		{name: "reject single IP past expiry still denies", ip: "198.51.100.8", wantStatus: 403, wantReason: "expired-deny"},
		{name: "reject IPv6 null expiry denies", ip: "2001:db8::1", wantStatus: 403, wantReason: "no-expiry-deny"},
		{name: "drop action is ignored", ip: "192.0.2.1", wantStatus: 200},
		{name: "limit-bandwidth action is ignored", ip: "192.0.2.2", wantStatus: 200},
		{name: "reason passing regex is kept", ip: "198.51.100.10", wantStatus: 403, wantReason: "valid.reason"},
		{name: "reason failing regex falls back", ip: "198.51.100.11", wantStatus: 403, wantReason: "bandage-fallback"},
		{name: "invalid reason falls back", ip: "198.51.100.12", wantStatus: 403, wantReason: "bandage-fallback"},
		{name: "missing reason falls back", ip: "198.51.100.13", wantStatus: 403, wantReason: "bandage-fallback"},
		{name: "null reason falls back", ip: "198.51.100.14", wantStatus: 403, wantReason: "bandage-fallback"},
		{name: "empty reason falls back", ip: "198.51.100.15", wantStatus: 403, wantReason: "bandage-fallback"},
		{name: "unmatched client allows", ip: "198.51.100.99", ua: "Fixture", wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, tt.ua)
			if res.status != tt.wantStatus || (tt.wantStatus == 403 && res.rejectReason != tt.wantReason) {
				t.Fatalf("got status=%d reason=%q, want status=%d reason=%q", res.status, res.rejectReason, tt.wantStatus, tt.wantReason)
			}
			if res.body != "" {
				t.Fatalf("response body = %q, want empty", res.body)
			}
		})
	}
}

func TestHTTPBandageV0MergesWithSimpleAndInlineSources(t *testing.T) {
	inlinePayload := `
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
sources:
  - name: inline-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "inline-reason"
      - cidr: "192.0.2.99/32"
        reason: "inline-block"
`
	simplePayload := `{
	  "findings": [
	    {"target": "203.0.113.0/25", "reasons": ["simple-reason"]}
	  ]
	}`
	bandagePayload := `{
	  "version": 0,
	  "reports": [
	    {"target": "203.0.113.0/24", "reason": "bandage-reason", "penalty": {"action": "reject"}},
	    {"target": "203.0.113.10/32", "reason": "bandage-host-reason", "penalty": {"action": "reject"}},
	    {"target": "192.0.2.99/32", "reason": "bandage-drop-reason", "penalty": {"action": "drop"}}
	  ]
	}`
	simpleSource := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, simplePayload)
	}))
	t.Cleanup(simpleSource.Close)
	bandageSource := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, bandagePayload)
	}))
	t.Cleanup(bandageSource.Close)

	cfgYAML := inlinePayload + fmt.Sprintf(`
  - name: remote-simple
    type: http
    format: simple
    url: %q
  - name: remote-bandage
    type: http
    format: bandage-v0
    url: %q
`, simpleSource.URL, bandageSource.URL)
	cfg := loadConfig(t, cfgYAML)
	cfg.Refresh.Interval = 50 * time.Millisecond
	cfg.Refresh.HTTP.Timeout = 2 * time.Second
	cfg.Refresh.HTTP.Retries = 0
	srv := startSeam(t, cfg)

	waitForDecision(t, srv, "203.0.113.5", "", 403, "bandage-reason:inline-reason:simple-reason")

	tests := []struct {
		name       string
		ip         string
		wantStatus int
		wantReason string
	}{
		{name: "merged CIDR reasons union sorted", ip: "203.0.113.5", wantStatus: 403, wantReason: "bandage-reason:inline-reason:simple-reason"},
		{name: "single host report adds reason", ip: "203.0.113.10", wantStatus: 403, wantReason: "bandage-host-reason:bandage-reason:inline-reason:simple-reason"},
		{name: "bandage drop does not remove inline deny", ip: "192.0.2.99", wantStatus: 403, wantReason: "inline-block"},
		{name: "unmatched client allows", ip: "192.0.2.200", wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, "")
			if res.status != tt.wantStatus || (tt.wantStatus == 403 && res.rejectReason != tt.wantReason) {
				t.Fatalf("got status=%d reason=%q, want status=%d reason=%q", res.status, res.rejectReason, tt.wantStatus, tt.wantReason)
			}
		})
	}
}

func TestHTTPBandageV0PayloadFailuresKeepEmptyAllowAll(t *testing.T) {
	const goodTarget = "203.0.113.99"
	goodPayload := fmt.Sprintf(`{"version":0,"reports":[{"target":%q,"reason":"good","penalty":{"action":"reject"}}]}`, goodTarget)
	rejectReport := fmt.Sprintf(`{"target":%q,"reason":"good","penalty":{"action":"reject"}}`, goodTarget)

	tests := []struct {
		name      string
		status    int
		body      string
		sourceURL string
		extra     string
	}{
		{name: "missing version", body: fmt.Sprintf(`{"reports":[%s]}`, rejectReport)},
		{name: "non-zero version", body: fmt.Sprintf(`{"version":1,"reports":[%s]}`, rejectReport)},
		{name: "negative version", body: fmt.Sprintf(`{"version":-1,"reports":[%s]}`, rejectReport)},
		{name: "string version", body: fmt.Sprintf(`{"version":"0","reports":[%s]}`, rejectReport)},
		{name: "null version", body: fmt.Sprintf(`{"version":null,"reports":[%s]}`, rejectReport)},
		{name: "invalid JSON", body: `{not json`},
		{name: "top-level array", body: `[]`},
		{name: "top-level null", body: `null`},
		{name: "top-level string", body: `"hello"`},
		{name: "reports wrong type", body: `{"version":0,"reports":"nope"}`},
		{name: "missing reports", body: `{"version":0}`},
		{name: "null reports", body: `{"version":0,"reports":null}`},
		{name: "non-200 status", status: stdhttp.StatusInternalServerError, body: goodPayload},
		{name: "oversized body", body: goodPayload + strings.Repeat(" ", 200), extra: "    max_bytes: 32\n"},
		{name: "transport error", sourceURL: "closed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := tt.sourceURL
			if url == "closed" {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen: %v", err)
				}
				url = "http://" + ln.Addr().String()
				_ = ln.Close()
			} else if url == "" {
				source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
					if tt.status != 0 {
						w.WriteHeader(tt.status)
					}
					_, _ = io.WriteString(w, tt.body)
				}))
				t.Cleanup(source.Close)
				url = source.URL
			}
			srv, buf := startLoggedSeam(t, loadConfig(t, httpBandageConfig(url, time.Hour, tt.extra)))
			waitForLog(t, buf, "refresh failed; keeping previous ruleset")
			res := requestAuth(t, nil, "GET", srv.URL+"/", goodTarget, "")
			if res.status != 200 || res.rejectReason != "" {
				t.Fatalf("got status=%d reason=%q, want allow from empty Ruleset", res.status, res.rejectReason)
			}
		})
	}
}

func TestHTTPBandageV0RefreshFailureKeepsLastGoodRuleset(t *testing.T) {
	goodPayload := `{"version":0,"reports":[{"target":"203.0.113.1","reason":"good","penalty":{"action":"reject"}}]}`
	var payload atomic.Value
	payload.Store(goodPayload)
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, payload.Load().(string))
	}))
	t.Cleanup(source.Close)

	srv, buf := startLoggedSeam(t, loadConfig(t, httpBandageConfig(source.URL, 30*time.Millisecond, "")))
	waitForDecision(t, srv, "203.0.113.1", "", 403, "good")

	// A later payload-level failure (unsupported version) aborts the Refresh.
	payload.Store(`{"version":1,"reports":[{"target":"198.51.100.1","reason":"new","penalty":{"action":"reject"}}]}`)
	waitForLog(t, buf, "refresh failed; keeping previous ruleset")

	waitForDecision(t, srv, "203.0.113.1", "", 403, "good")
	waitForDecision(t, srv, "198.51.100.1", "", 200, "")
}

func TestHTTPBandageV0MalformedReportsAndAllSkippedGuard(t *testing.T) {
	t.Run("malformed entries skipped with warnings while valid entries apply", func(t *testing.T) {
		payload := `{
		  "version": 0,
		  "reports": [
		    {"target": 123, "reason": "num", "penalty": {"action": "reject"}},
		    {"reason": "missing-target", "penalty": {"action": "reject"}},
		    {"target": "not-an-ip", "reason": "bad-ip", "penalty": {"action": "reject"}},
		    {"target": "203.0.113.20", "reason": 42, "penalty": {"action": "reject"}},
		    {"target": "203.0.113.21", "reason": "reject-valid", "penalty": {"action": "reject"}},
		    "not-an-object"
		  ]
		}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)

		srv, buf := startLoggedSeam(t, loadConfig(t, httpBandageConfig(source.URL, time.Hour, "")))
		waitForDecision(t, srv, "203.0.113.21", "", 403, "reject-valid")
		waitForLog(t, buf, "skipped malformed source rules")
		logs := buf.String()
		for _, want := range []string{
			"reports[0]: target must be a string",
			"reports[1]: missing target",
			"reports[2]:",
			"reports[3]: reason must be a string",
			"reports[5]: report must be an object",
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("logs missing warning %q; logs=%s", want, logs)
			}
		}

		checks := []struct {
			ip         string
			wantStatus int
			wantReason string
		}{
			{ip: "203.0.113.21", wantStatus: 403, wantReason: "reject-valid"},
			{ip: "203.0.113.20", wantStatus: 200},
			{ip: "198.51.100.1", wantStatus: 200},
		}
		for _, c := range checks {
			res := requestAuth(t, nil, "GET", srv.URL+"/", c.ip, "")
			if res.status != c.wantStatus || (c.wantStatus == 403 && res.rejectReason != c.wantReason) {
				t.Errorf("ip=%q: got status=%d reason=%q, want %d %q", c.ip, res.status, res.rejectReason, c.wantStatus, c.wantReason)
			}
		}
	})

	t.Run("missing or malformed penalty is skipped with warnings", func(t *testing.T) {
		payload := `{
		  "version": 0,
		  "reports": [
		    {"target": "203.0.113.30", "reason": "missing-penalty"},
		    {"target": "203.0.113.31", "reason": "null-penalty", "penalty": null},
		    {"target": "203.0.113.32", "reason": "bad-penalty", "penalty": "reject"},
		    {"target": "203.0.113.33", "reason": "missing-action", "penalty": {}},
		    {"target": "203.0.113.34", "reason": "null-action", "penalty": {"action": null}},
		    {"target": "203.0.113.35", "reason": "bad-action", "penalty": {"action": 1}},
		    {"target": "203.0.113.36", "reason": "empty-action", "penalty": {"action": ""}},
		    {"target": "203.0.113.37", "reason": "drop-reason", "penalty": {"action": "drop"}},
		    {"target": "203.0.113.38", "reason": "limit-reason", "penalty": {"action": "limit-bandwidth"}},
		    {"target": "203.0.113.39", "reason": "reject-valid", "penalty": {"action": "reject"}}
		  ]
		}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)

		srv, buf := startLoggedSeam(t, loadConfig(t, httpBandageConfig(source.URL, time.Hour, "")))
		waitForDecision(t, srv, "203.0.113.39", "", 403, "reject-valid")
		waitForLog(t, buf, "skipped malformed source rules")
		logs := buf.String()
		for _, want := range []string{
			`"skipped":7`,
			"reports[0]: missing penalty",
			"reports[1]: missing penalty",
			"reports[2]: penalty must be an object",
			"reports[3]: missing penalty.action",
			"reports[4]: missing penalty.action",
			"reports[5]: penalty.action must be a string",
			"reports[6]: penalty.action must not be empty",
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("logs missing warning %q; logs=%s", want, logs)
			}
		}
		for _, dropped := range []string{"203.0.113.30", "203.0.113.36", "203.0.113.37", "203.0.113.38"} {
			res := requestAuth(t, nil, "GET", srv.URL+"/", dropped, "")
			if res.status != 200 {
				t.Errorf("target %s: status = %d, want allow", dropped, res.status)
			}
		}
	})

	t.Run("all reports with missing penalty skipped fails the source", func(t *testing.T) {
		payload := `{
		  "version": 0,
		  "reports": [
		    {"target": "203.0.113.1", "reason": "missing-penalty"},
		    {"target": "203.0.113.2", "reason": "missing-action", "penalty": {}}
		  ]
		}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)

		srv, buf := startLoggedSeam(t, loadConfig(t, httpBandageConfig(source.URL, time.Hour, "")))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
		if !strings.Contains(buf.String(), "malformed and skipped") {
			t.Fatalf("logs do not mention all-skipped failure; logs=%s", buf.String())
		}
		res := requestAuth(t, nil, "GET", srv.URL+"/", "203.0.113.1", "")
		if res.status != 200 {
			t.Fatalf("status = %d, want allow from empty Ruleset", res.status)
		}
	})

	t.Run("all reports skipped fails the source", func(t *testing.T) {
		payload := `{
		  "version": 0,
		  "reports": [
		    {"target": "203.0.113.1", "reason": 42, "penalty": {"action": "reject"}},
		    {"target": "not-an-ip", "reason": "bad", "penalty": {"action": "reject"}}
		  ]
		}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)

		srv, buf := startLoggedSeam(t, loadConfig(t, httpBandageConfig(source.URL, time.Hour, "")))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
		if !strings.Contains(buf.String(), "malformed and skipped") {
			t.Fatalf("logs do not mention all-skipped failure; logs=%s", buf.String())
		}
		res := requestAuth(t, nil, "GET", srv.URL+"/", "203.0.113.1", "")
		if res.status != 200 {
			t.Fatalf("status = %d, want allow from empty Ruleset", res.status)
		}
	})

	t.Run("reports containing only drop actions is not all-skipped", func(t *testing.T) {
		payload := `{
		  "version": 0,
		  "reports": [
		    {"target": "203.0.113.1", "reason": "drop", "penalty": {"action": "drop"}}
		  ]
		}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)

		srv, buf := startLoggedSeam(t, loadConfig(t, httpBandageConfig(source.URL, time.Hour, "")))
		waitForLog(t, buf, "ruleset refreshed")
		if strings.Contains(buf.String(), "refresh failed") {
			t.Fatalf("unexpected refresh failure; logs=%s", buf.String())
		}
		res := requestAuth(t, nil, "GET", srv.URL+"/", "203.0.113.1", "")
		if res.status != 200 {
			t.Fatalf("status = %d, want allow", res.status)
		}
	})
}
