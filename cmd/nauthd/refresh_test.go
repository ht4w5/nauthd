package main

import (
	"context"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/identity"
	"github.com/ht4w5/nauthd/internal/infra/config"
)

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func startLoggedSeam(t *testing.T, cfg *config.Config) (*httptest.Server, *syncBuffer) {
	t.Helper()
	buf := &syncBuffer{}
	logger := zerolog.New(buf).Level(zerolog.DebugLevel).With().Timestamp().Logger()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	handler, err := newHandlerContext(ctx, cfg, logger)
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, buf
}

func waitForDecision(t *testing.T, srv *httptest.Server, ip, ua string, wantStatus int, wantReason string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last authResult
	for {
		last = requestAuth(t, nil, "GET", srv.URL+"/", ip, ua)
		matched := last.status == wantStatus && (wantStatus != 403 || last.rejectReason == wantReason)
		if matched {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("decision for ip=%q ua=%q = status %d reason %q, want status %d reason %q",
				ip, ua, last.status, last.rejectReason, wantStatus, wantReason)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForLog(t *testing.T, buf *syncBuffer, substr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if strings.Contains(buf.String(), substr) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("logs do not contain %q; logs=%s", substr, buf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func httpSimpleConfig(url string, interval time.Duration) string {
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
  - name: remote-simple
    type: http
    format: simple
    url: %q
`, interval, url)
}

func TestHTTPSimpleSourceInitialRefreshAndUserAgent(t *testing.T) {
	var gotUserAgent atomic.Value
	payload := `{
	  "findings": [
	    {"target": "203.0.113.0/24", "reasons": ["ip-reason"]},
	    {"target": "198.51.100.7", "reasons": ["single-ip-reason"]}
	  ],
	  "findings_ua": [
	    {"target": "BadBot/1.0", "reasons": ["ua-reason"]}
	  ],
	  "findings_whitelisted": [
	    {"target": "192.0.2.0/24", "reasons": ["ignored-whitelist"]}
	  ],
	  "metrics": {"requests": 123},
	  "timestamp": "2026-01-01T00:00:00Z"
	}`
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		gotUserAgent.Store(r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(source.Close)

	srv := startSeam(t, loadConfig(t, httpSimpleConfig(source.URL, time.Hour)))
	waitForDecision(t, srv, "198.51.100.7", "", 403, "single-ip-reason")

	if got, _ := gotUserAgent.Load().(string); got != identity.UserAgent() {
		t.Fatalf("outbound User-Agent = %q, want identity.UserAgent() %q", got, identity.UserAgent())
	}
	tests := []struct {
		name       string
		ip         string
		ua         string
		wantStatus int
		wantReason string
	}{
		{name: "unmatched allows", ip: "198.51.100.8", wantStatus: 200},
		{name: "CIDR deny", ip: "203.0.113.9", wantStatus: 403, wantReason: "ip-reason"},
		{name: "single IP deny", ip: "198.51.100.7", wantStatus: 403, wantReason: "single-ip-reason"},
		{name: "UA deny", ip: "198.51.100.8", ua: "BadBot/1.0", wantStatus: 403, wantReason: "ua-reason"},
		{name: "UA exact match only", ip: "198.51.100.8", ua: "badbot/1.0", wantStatus: 200},
		{name: "overlapping CIDR and UA union reasons", ip: "203.0.113.9", ua: "BadBot/1.0", wantStatus: 403, wantReason: "ip-reason:ua-reason"},
		{name: "findings_whitelisted is ignored", ip: "192.0.2.1", wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, tt.ua)
			if res.status != tt.wantStatus || (tt.wantStatus == 403 && res.rejectReason != tt.wantReason) {
				t.Fatalf("got status=%d reason=%q, want status=%d reason=%q", res.status, res.rejectReason, tt.wantStatus, tt.wantReason)
			}
		})
	}
}

func TestHTTPSimpleSourceReasonResolution(t *testing.T) {
	payload := `{
	  "findings": [
	    {"target": "203.0.113.1", "reasons": ["zeta", "alpha", "zeta"]},
	    {"target": "203.0.113.2", "reasons_str": "beta:gamma"},
	    {"target": "203.0.113.3", "reasons": ["valid"], "reasons_str": "ignored"},
	    {"target": "203.0.113.4", "reasons": ["Bad Reason", "ok"], "reasons_str": "x"},
	    {"target": "203.0.113.5"},
	    {"target": "203.0.113.6", "reasons": []},
	    {"target": "203.0.113.7", "reasons_str": "ok2:bad reason"},
	    {"target": "203.0.113.8", "reasons": null},
	    {"target": "203.0.113.9", "reasons_str": null},
	    {"target": "203.0.113.10", "reasons_str": ""},
	    {"target": "203.0.113.11", "reasons": [""]}
	  ],
	  "findings_ua": [
	    {"target": "ReasonBot/1.0", "reasons_str": "ua1:Invalid!_x"}
	  ],
	  "findings_whitelisted": [{"target": "203.0.113.0/24", "reasons": ["whitelisted-ignored"]}]
	}`
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(source.Close)

	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    retries: 0
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
    reason_regex: "^[a-z0-9.-]+$"
    reason_fallback: "fallback-reason"
`, source.URL)
	srv := startSeam(t, loadConfig(t, cfgYAML))
	waitForDecision(t, srv, "203.0.113.1", "", 403, "alpha:zeta")

	tests := []struct {
		ip         string
		ua         string
		wantStatus int
		wantReason string
	}{
		{ip: "203.0.113.1", wantStatus: 403, wantReason: "alpha:zeta"},
		{ip: "203.0.113.2", wantStatus: 403, wantReason: "beta:gamma"},
		{ip: "203.0.113.3", wantStatus: 403, wantReason: "valid"},
		{ip: "203.0.113.4", wantStatus: 403, wantReason: "fallback-reason:ok"},
		{ip: "203.0.113.5", wantStatus: 403, wantReason: "fallback-reason"},
		{ip: "203.0.113.6", wantStatus: 403, wantReason: "fallback-reason"},
		{ip: "203.0.113.7", wantStatus: 403, wantReason: "fallback-reason:ok2"},
		{ip: "203.0.113.8", wantStatus: 403, wantReason: "fallback-reason"},
		{ip: "203.0.113.9", wantStatus: 403, wantReason: "fallback-reason"},
		{ip: "203.0.113.10", wantStatus: 403, wantReason: "fallback-reason"},
		{ip: "203.0.113.11", wantStatus: 403, wantReason: "fallback-reason"},
		{ip: "198.51.100.1", ua: "ReasonBot/1.0", wantStatus: 403, wantReason: "fallback-reason:ua1"},
		{ip: "198.51.100.1", ua: "reasonbot/1.0", wantStatus: 200},
	}
	for _, tt := range tests {
		res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, tt.ua)
		if res.status != tt.wantStatus || (tt.wantStatus == 403 && res.rejectReason != tt.wantReason) {
			t.Errorf("ip=%q ua=%q: got status=%d reason=%q, want status=%d reason=%q",
				tt.ip, tt.ua, res.status, res.rejectReason, tt.wantStatus, tt.wantReason)
		}
	}
}

func TestHTTPSimpleSourcePayloadFailuresKeepEmptyAllowAll(t *testing.T) {
	const goodTarget = "203.0.113.99"
	goodPayload := fmt.Sprintf(`{"findings":[{"target":%q,"reasons":["good"]}]}`, goodTarget)

	tests := []struct {
		name    string
		handler func(w stdhttp.ResponseWriter, r *stdhttp.Request)
		extra   string
		check   func(t *testing.T, redirectHits *atomic.Int32)
	}{
		{
			name: "redirect is not followed",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				if r.URL.Path == "/good" {
					_, _ = io.WriteString(w, goodPayload)
					return
				}
				stdhttp.Redirect(w, r, "/good", stdhttp.StatusFound)
			},
			check: func(t *testing.T, redirectHits *atomic.Int32) {
				if redirectHits == nil {
					t.Fatal("missing redirect hit counter")
				}
			},
		},
		{
			name: "non-200 status fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				w.WriteHeader(stdhttp.StatusInternalServerError)
				_, _ = io.WriteString(w, goodPayload)
			},
		},
		{
			name: "204 is not success",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				w.WriteHeader(stdhttp.StatusNoContent)
			},
		},
		{
			name: "invalid JSON fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, `{not json`)
			},
		},
		{
			name: "top-level array fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, `[]`)
			},
		},
		{
			name: "top-level string fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, `"hello"`)
			},
		},
		{
			name: "top-level null fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, `null`)
			},
		},
		{
			name: "missing both arrays fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, `{"unrelated":[]}`)
			},
		},
		{
			name: "findings wrong top-level type fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, `{"findings":"nope"}`)
			},
		},
		{
			name: "oversized body fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, goodPayload)
				for i := 0; i < 200; i++ {
					_, _ = io.WriteString(w, " ")
				}
			},
			extra: "    max_bytes: 32\n",
		},
		{
			name: "per-attempt timeout fails",
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				select {
				case <-r.Context().Done():
				case <-time.After(500 * time.Millisecond):
					_, _ = io.WriteString(w, goodPayload)
				}
			},
			extra: "    timeout: 50ms\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var redirectHits atomic.Int32
			source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				if r.URL.Path == "/good" {
					redirectHits.Add(1)
				}
				tt.handler(w, r)
			}))
			t.Cleanup(source.Close)
			cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 0
    max_bytes: 1048576
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
%s`, source.URL, tt.extra)
			srv, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
			waitForLog(t, buf, "refresh failed; keeping previous ruleset")
			// An initial fetch failure leaves the empty allow-all Ruleset.
			res := requestAuth(t, nil, "GET", srv.URL+"/", goodTarget, "")
			if res.status != 200 || res.rejectReason != "" {
				t.Fatalf("got status=%d reason=%q, want allow without reason", res.status, res.rejectReason)
			}
			if tt.name == "redirect is not followed" && redirectHits.Load() != 0 {
				t.Fatalf("redirect target was followed %d times, want 0", redirectHits.Load())
			}
			if tt.check != nil {
				tt.check(t, &redirectHits)
			}
		})
	}
}

func TestHTTPSimpleSourceMalformedEntriesAndShapeRules(t *testing.T) {
	t.Run("malformed entries skipped with warnings while valid entries apply", func(t *testing.T) {
		payload := `{
		  "findings": [
		    {"target": 123, "reasons": ["num"]},
		    {"reasons": ["missing"]},
		    {"target": "not-an-ip", "reasons": ["bad"]},
		    {"target": "203.0.113.3", "reasons": 42},
		    {"target": "203.0.113.1", "reasons": ["good-ip"]},
		    {"target": "198.51.100.2/24", "reasons": ["cidr-ok"]},
		    {"target": "203.0.113.4", "reasons_str": 42},
		    {"target": "203.0.113.5", "reasons": ["ok", 42]}
		  ],
		  "findings_ua": [
		    {"target": "", "reasons": ["empty-ua"]},
		    {"target": null, "reasons": ["null"]},
		    {"target": "OKBot/1.0", "reasons": ["ua-ok"]}
		  ]
		}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)
		srv, buf := startLoggedSeam(t, loadConfig(t, httpSimpleConfig(source.URL, time.Hour)))
		waitForDecision(t, srv, "203.0.113.1", "", 403, "good-ip")
		waitForLog(t, buf, "skipped malformed source rules")
		logs := buf.String()
		for _, want := range []string{
			"findings[0]: target must be a string",
			"findings[1]: missing target",
			"findings[2]:",
			"findings[3]: reasons must be an array of strings",
			"findings[6]: reasons_str must be a string",
			"findings[7]: reasons must be an array of strings",
			"findings_ua[0]: empty user_agent target",
			"findings_ua[1]: missing target",
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("logs missing warning %q; logs=%s", want, logs)
			}
		}
		checks := []struct {
			ip         string
			ua         string
			wantStatus int
			wantReason string
		}{
			{ip: "198.51.100.2", wantStatus: 403, wantReason: "cidr-ok"},
			{ip: "192.0.2.1", ua: "OKBot/1.0", wantStatus: 403, wantReason: "ua-ok"},
			{ip: "impossible-target-that-is-not-an-ip", wantStatus: 200},
			{ip: "203.0.113.3", wantStatus: 200},
			{ip: "203.0.113.4", wantStatus: 200},
			{ip: "203.0.113.5", wantStatus: 200},
			{ip: "192.0.2.1", ua: "", wantStatus: 200},
		}
		for _, c := range checks {
			res := requestAuth(t, nil, "GET", srv.URL+"/", c.ip, c.ua)
			if res.status != c.wantStatus || (c.wantStatus == 403 && res.rejectReason != c.wantReason) {
				t.Errorf("ip=%q ua=%q: got status=%d reason=%q, want %d %q", c.ip, c.ua, res.status, res.rejectReason, c.wantStatus, c.wantReason)
			}
		}
	})

	t.Run("all entries skipped fails the source", func(t *testing.T) {
		payload := `{"findings":[{"target":"not-an-ip"},{"reasons":["missing"]}]}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)
		srv, buf := startLoggedSeam(t, loadConfig(t, httpSimpleConfig(source.URL, time.Hour)))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
		if !strings.Contains(buf.String(), "malformed and skipped") {
			t.Fatalf("logs do not mention all-skipped failure; logs=%s", buf.String())
		}
		if res := requestAuth(t, nil, "GET", srv.URL+"/", "203.0.113.1", ""); res.status != 200 {
			t.Fatalf("status = %d, want allow from empty Ruleset", res.status)
		}
	})

	t.Run("missing findings_ua is empty", func(t *testing.T) {
		payload := `{"findings":[{"target":"203.0.113.1","reasons":["ip-only"]}]}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)
		srv := startSeam(t, loadConfig(t, httpSimpleConfig(source.URL, time.Hour)))
		waitForDecision(t, srv, "203.0.113.1", "", 403, "ip-only")
	})

	t.Run("missing findings is empty", func(t *testing.T) {
		payload := `{"findings_ua":[{"target":"OnlyBot/1.0","reasons":["ua-only"]}]}`
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(source.Close)
		srv := startSeam(t, loadConfig(t, httpSimpleConfig(source.URL, time.Hour)))
		waitForDecision(t, srv, "198.51.100.1", "OnlyBot/1.0", 403, "ua-only")
	})
}

func TestRefreshSwapsSuccessfulAndKeepsLastGoodOnFailure(t *testing.T) {
	var payloadA atomic.Value
	var payloadB atomic.Value
	payloadA.Store(`{"findings":[{"target":"203.0.113.1","reasons":["from-a"]}]}`)
	payloadB.Store(`{"findings":[{"target":"203.0.113.1","reasons":["from-b"]}]}`)
	sourceA := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, payloadA.Load().(string))
	}))
	t.Cleanup(sourceA.Close)
	sourceB := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, payloadB.Load().(string))
	}))
	t.Cleanup(sourceB.Close)

	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: debug
  output: stderr
refresh:
  interval: 30ms
  http:
    timeout: 1s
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
`, sourceA.URL, sourceB.URL)
	srv, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))

	// Merged multi-Source Ruleset unions Reasons across Sources.
	waitForDecision(t, srv, "203.0.113.1", "", 403, "from-a:from-b")

	// Successful Refresh swaps in updated Rules from all Sources.
	payloadA.Store(`{"findings":[{"target":"198.51.100.1","reasons":["new-a"]}]}`)
	payloadB.Store(`{"findings":[{"target":"198.51.100.1","reasons":["new-b"]}]}`)
	waitForDecision(t, srv, "198.51.100.1", "", 403, "new-a:new-b")
	waitForDecision(t, srv, "203.0.113.1", "", 200, "")

	// A failing Source aborts the whole Refresh and keeps the last-good Ruleset.
	payloadA.Store(`{not valid json`)
	waitForLog(t, buf, "refresh failed; keeping previous ruleset")
	// Wait until at least one more failed refresh has completed, then re-check.
	waitForDecision(t, srv, "198.51.100.1", "", 403, "new-a:new-b")
	waitForDecision(t, srv, "203.0.113.1", "", 200, "")
}

func TestRefreshSerializesAndSkipsMissedTicks(t *testing.T) {
	payload := `{"findings":[{"target":"203.0.113.1","reasons":["initial"]}]}`
	var requests atomic.Int32
	var active atomic.Int32
	var maxActive atomic.Int32
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseBlocked := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseBlocked()

	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		n := requests.Add(1)
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)
		if n == 2 {
			select {
			case <-release:
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(source.Close)

	srv := startSeam(t, loadConfig(t, httpSimpleConfig(source.URL, 30*time.Millisecond)))
	waitForDecision(t, srv, "203.0.113.1", "", 403, "initial")

	deadline := time.Now().Add(2 * time.Second)
	for requests.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("second refresh never started; requests=%d", requests.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Hold the second refresh open across many ticks. No overlapping refresh
	// may start and missed ticks must be skipped.
	time.Sleep(200 * time.Millisecond)
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests during blocked refresh = %d, want 2 (missed ticks skipped)", got)
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("max concurrent refreshes = %d, want 1", got)
	}
	releaseBlocked()
	deadline = time.Now().Add(2 * time.Second)
	for requests.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("refresh loop did not resume after release; requests=%d", requests.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("max concurrent refreshes = %d, want 1 after release", got)
	}
}

func TestConcurrentRequestsDuringRefreshSwaps(t *testing.T) {
	payloadA := `{"findings":[{"target":"203.0.113.1","reasons":["set-a"]}]}`
	payloadB := `{"findings":[{"target":"198.51.100.1","reasons":["set-b"]}]}`
	var toggle atomic.Int32
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if toggle.Add(1)%2 == 0 {
			_, _ = io.WriteString(w, payloadA)
		} else {
			_, _ = io.WriteString(w, payloadB)
		}
	}))
	t.Cleanup(source.Close)

	srv := startSeam(t, loadConfig(t, httpSimpleConfig(source.URL, 5*time.Millisecond)))
	// Ensure the first refresh has produced some Ruleset before concurrent traffic.
	deadline := time.Now().Add(2 * time.Second)
	for toggle.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("source never fetched")
		}
		time.Sleep(5 * time.Millisecond)
	}

	const workers = 8
	const iterations = 60
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				ip := "203.0.113.1"
				reason := "set-a"
				if j%2 == 1 {
					ip = "198.51.100.1"
					reason = "set-b"
				}
				res := requestAuth(t, nil, "GET", srv.URL+"/", ip, "")
				switch {
				case res.status == 200:
				case res.status == 403 && res.rejectReason == reason:
				default:
					errCh <- fmt.Errorf("ip=%s got status=%d reason=%q, want 200 or 403 %q", ip, res.status, res.rejectReason, reason)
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
}
