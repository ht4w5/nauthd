package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/infra/config"
)

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func loadConfig(t *testing.T, contents string) *config.Config {
	t.Helper()
	path := writeConfig(t, contents)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return cfg
}

func startTCPServer(t *testing.T, cfg *config.Config) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	handler, err := newHandlerContext(ctx, cfg, zerolog.Nop())
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := newServer(handler)
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return "http://" + ln.Addr().String()
}

func startSeam(t *testing.T, cfg *config.Config) *httptest.Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	handler, err := newHandlerContext(ctx, cfg, zerolog.Nop())
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

type authResult struct {
	status       int
	protoMajor   int
	rejectReason string
	reasonValues []string
	body         string
}

func requestAuth(t *testing.T, client *stdhttp.Client, method, url string, ip, ua string, headers ...string) authResult {
	t.Helper()
	var body io.Reader
	if method == stdhttp.MethodPost || method == stdhttp.MethodPut || method == stdhttp.MethodPatch {
		body = strings.NewReader("ignored request body")
	}
	req, err := stdhttp.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if ip != "" {
		req.Header.Set("Nauthd-Real-IP", ip)
	}
	if ua != "" {
		req.Header.Set("Nauthd-User-Agent", ua)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	if client == nil {
		client = stdhttp.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	rawBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return authResult{
		status:       resp.StatusCode,
		protoMajor:   resp.ProtoMajor,
		rejectReason: resp.Header.Get("Nauthd-Reject-Reason"),
		reasonValues: resp.Header.Values("Nauthd-Reject-Reason"),
		body:         string(rawBody),
	}
}

const inlineCIDRConfig = `
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
      - cidr: "2001:db8:abcd::/48"
        reason: "static-v6-block"
`

func TestAuthEndpointInlineCIDRDecisions(t *testing.T) {
	srv := startSeam(t, loadConfig(t, inlineCIDRConfig))

	tests := []struct {
		name       string
		method     string
		path       string
		ip         string
		ua         string
		extra      []string
		wantStatus int
		wantReason string
	}{
		{name: "allow IPv4 unmatched", method: "GET", path: "/", ip: "198.51.100.7", wantStatus: 200},
		{name: "deny IPv4", method: "GET", path: "/", ip: "203.0.113.42", wantStatus: 403, wantReason: "static-cidr-block"},
		{name: "deny IPv4 POST body ignored", method: "POST", path: "/arbitrary/path", ip: "203.0.113.42", wantStatus: 403, wantReason: "static-cidr-block"},
		{name: "deny IPv4 DELETE query", method: "DELETE", path: "/x?y=z", ip: "203.0.113.1", wantStatus: 403, wantReason: "static-cidr-block"},
		{name: "deny IPv4 PATCH", method: "PATCH", path: "/", ip: "203.0.113.1", wantStatus: 403, wantReason: "static-cidr-block"},
		{name: "deny IPv4 OPTIONS", method: "OPTIONS", path: "/", ip: "203.0.113.1", wantStatus: 403, wantReason: "static-cidr-block"},
		{name: "deny IPv6", method: "PUT", path: "/ipv6", ip: "2001:db8:abcd:1234::1", wantStatus: 403, wantReason: "static-v6-block"},
		{name: "allow IPv6 unmatched", method: "GET", path: "/", ip: "2001:db8:abce::1", wantStatus: 200},
		{name: "deny IPv4-mapped IPv6", method: "GET", path: "/", ip: "::ffff:203.0.113.42", wantStatus: 403, wantReason: "static-cidr-block"},
		{name: "deny IPv4 with surrounding whitespace", method: "GET", path: "/", ip: " 203.0.113.42\t", wantStatus: 403, wantReason: "static-cidr-block"},
		{name: "missing IP allows", method: "GET", path: "/", ip: "", ua: "BadBot/1.0", wantStatus: 200},
		{name: "empty IP allows", method: "GET", path: "/", ip: "   ", wantStatus: 200},
		{name: "IP with port allows", method: "GET", path: "/", ip: "203.0.113.42:1234", wantStatus: 200},
		{name: "bracketed IPv6 allows", method: "GET", path: "/", ip: "[2001:db8:abcd::1]", wantStatus: 200},
		{name: "CIDR as IP allows", method: "GET", path: "/", ip: "203.0.113.0/24", wantStatus: 200},
		{name: "comma list allows", method: "GET", path: "/", ip: "203.0.113.42, 10.0.0.1", wantStatus: 200},
		{name: "IPv6 zone allows", method: "GET", path: "/", ip: "fe80::1%eth0", wantStatus: 200},
		{name: "multi-value IP allows", method: "GET", path: "/", extra: []string{"Nauthd-Real-IP", "203.0.113.42", "Nauthd-Real-IP", "198.51.100.1"}, wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, tt.method, srv.URL+tt.path, tt.ip, tt.ua, tt.extra...)
			if res.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d (reason %q)", res.status, tt.wantStatus, res.rejectReason)
			}
			if tt.wantStatus == 403 {
				if res.rejectReason != tt.wantReason {
					t.Fatalf("reject reason = %q, want %q", res.rejectReason, tt.wantReason)
				}
				if len(res.reasonValues) != 1 {
					t.Fatalf("Reject reason values = %v, want exactly one", res.reasonValues)
				}
			} else if len(res.reasonValues) != 0 || res.rejectReason != "" {
				t.Fatalf("allowed response has Reject reason %v", res.reasonValues)
			}
			if res.body != "" {
				t.Fatalf("response body = %q, want empty", res.body)
			}
		})
	}
}

func TestInlineReasonFallbackAndRegex(t *testing.T) {
	longReason := strings.Repeat("a", 257)
	cfgYAML := fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.1/32"
        reason: ""
      - cidr: "203.0.113.2/32"
      - cidr: "203.0.113.3/32"
        reason: "bad reason"
      - cidr: "203.0.113.4/32"
        reason: "bad:colon"
      - cidr: "203.0.113.5/32"
        reason: "caf\u00e9"
      - cidr: "203.0.113.6/32"
        reason: "%s"
      - cidr: "203.0.113.7/32"
        reason: "bad\nline"
      - cidr: "203.0.113.8/32"
        reason: "bad\ttab"
      - cidr: "203.0.113.9/32"
        reason: "bad\u0001control"
  - name: regex-source
    type: inline
    reason_regex: "^[a-z0-9._-]+$"
    reason_fallback: "fallback-reason"
    entries:
      - cidr: "198.51.100.10/32"
        reason: "allowed-reason"
      - cidr: "198.51.100.11/32"
        reason: "BadReason"
      - cidr: "198.51.100.12/32"
        reason: ""
      - cidr: "198.51.100.13/32"
        reason: "bad:colon"
  - name: regex-name-fallback
    type: inline
    reason_regex: "^[a-z0-9._-]+$"
    entries:
      - cidr: "192.0.2.1/32"
        reason: "Invalid"
`, longReason)
	srv := startSeam(t, loadConfig(t, cfgYAML))

	tests := []struct {
		ip   string
		want string
	}{
		{ip: "203.0.113.1", want: "static-block"},
		{ip: "203.0.113.2", want: "static-block"},
		{ip: "203.0.113.3", want: "static-block"},
		{ip: "203.0.113.4", want: "static-block"},
		{ip: "203.0.113.5", want: "static-block"},
		{ip: "203.0.113.6", want: "static-block"},
		{ip: "203.0.113.7", want: "static-block"},
		{ip: "203.0.113.8", want: "static-block"},
		{ip: "203.0.113.9", want: "static-block"},
		{ip: "198.51.100.10", want: "allowed-reason"},
		{ip: "198.51.100.11", want: "fallback-reason"},
		{ip: "198.51.100.12", want: "fallback-reason"},
		{ip: "198.51.100.13", want: "fallback-reason"},
		{ip: "192.0.2.1", want: "regex-name-fallback"},
	}
	for _, tt := range tests {
		res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, "")
		if res.status != 403 {
			t.Errorf("ip %s: status = %d, want 403", tt.ip, res.status)
			continue
		}
		if res.rejectReason != tt.want {
			t.Errorf("ip %s: reject reason = %q, want %q", tt.ip, res.rejectReason, tt.want)
		}
	}
}

func TestServerServesHTTP1AndUnencryptedHTTP2(t *testing.T) {
	baseURL := startTCPServer(t, loadConfig(t, inlineCIDRConfig))

	t.Run("unencrypted HTTP/2", func(t *testing.T) {
		protocols := new(stdhttp.Protocols)
		protocols.SetUnencryptedHTTP2(true)
		tr := &stdhttp.Transport{Protocols: protocols}
		defer tr.CloseIdleConnections()

		res := requestAuth(t, &stdhttp.Client{Transport: tr}, "GET", baseURL+"/any/path", "203.0.113.9", "")
		if res.protoMajor != 2 {
			t.Fatalf("proto major = %d, want 2", res.protoMajor)
		}
		if res.status != 403 {
			t.Fatalf("status = %d, want 403", res.status)
		}
		if res.rejectReason != "static-cidr-block" {
			t.Fatalf("reject reason = %q, want static-cidr-block", res.rejectReason)
		}
		if res.body != "" {
			t.Fatalf("body = %q, want empty", res.body)
		}
	})

	t.Run("HTTP/1.1", func(t *testing.T) {
		protocols := new(stdhttp.Protocols)
		protocols.SetHTTP1(true)
		tr := &stdhttp.Transport{Protocols: protocols}
		defer tr.CloseIdleConnections()

		res := requestAuth(t, &stdhttp.Client{Transport: tr}, "GET", baseURL+"/any/path", "203.0.113.9", "")
		if res.protoMajor != 1 {
			t.Fatalf("proto major = %d, want 1", res.protoMajor)
		}
		if res.status != 403 {
			t.Fatalf("status = %d, want 403", res.status)
		}
		if res.rejectReason != "static-cidr-block" {
			t.Fatalf("reject reason = %q, want static-cidr-block", res.rejectReason)
		}
		if res.body != "" {
			t.Fatalf("body = %q, want empty", res.body)
		}
	})
}

func TestGracefulShutdownDrainsInFlightRequests(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	srv := &stdhttp.Server{Handler: stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		close(started)
		<-release
		w.WriteHeader(204)
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- serve(ctx, ln, srv, zerolog.Nop())
	}()

	responseCh := make(chan *stdhttp.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := stdhttp.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			errCh <- err
			return
		}
		responseCh <- resp
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request never reached handler")
	}
	cancel()
	select {
	case err := <-serveDone:
		t.Fatalf("serve returned before in-flight request drained: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-errCh:
		t.Fatalf("client error: %v", err)
	case resp := <-responseCh:
		defer resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Fatalf("status = %d, want 204", resp.StatusCode)
		}
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("serve error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not exit after shutdown")
	}
}

func TestRunListenOverrideAndLogOutput(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout, stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- Run(ctx, Options{
			ConfigPath: cfgPath,
			Listen:     addr,
			LogLevel:   "info",
			LogFormat:  "json",
		}, &stdout, &stderr)
	}()

	var res authResult
	deadline := time.Now().Add(3 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatalf("server did not start; stderr=%q", stderr.String())
		}
		req, _ := stdhttp.NewRequest("GET", "http://"+addr+"/", nil)
		req.Header.Set("Nauthd-Real-IP", "203.0.113.5")
		resp, err := stdhttp.DefaultClient.Do(req)
		if err != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		res = authResult{status: resp.StatusCode, rejectReason: resp.Header.Get("Nauthd-Reject-Reason"), body: string(body)}
		break
	}
	if res.status != 403 || res.rejectReason != "static-cidr-block" {
		t.Fatalf("got status=%d reason=%q, want 403 static-cidr-block", res.status, res.rejectReason)
	}

	cancel()
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("run exit code = %d, want 0; stderr=%q", code, stderr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not exit on context cancellation")
	}

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	logs := string(logData)
	for _, want := range []string{`"message":"starting nauthd"`, `"message":"shutting down"`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log file missing %q; content=%q", want, logs)
		}
	}
}

func TestConcurrentRequestsAndIPv4MappedIPv6(t *testing.T) {
	// Exercises concurrent request handling through the assembled handler
	// under -race, plus direct domain matching for an IPv4-mapped IPv6 client.
	cfg := loadConfig(t, inlineCIDRConfig)
	handler, err := newHandler(cfg, zerolog.Nop())
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	rs := acl.NewRuleset([]acl.Rule{acl.NewCIDRRule(mustPrefix(t, "203.0.113.0/24"), "r")}, nil, 2048)
	if d := rs.Match(mustAddr(t, "::ffff:203.0.113.4"), ""); d.Allowed || d.RejectReason != "r" {
		t.Fatalf("mapped IPv6 decision = %+v, want deny r", d)
	}
	if d := rs.Match(mustAddr(t, "198.51.100.1"), ""); !d.Allowed {
		t.Fatalf("unmatched decision = %+v, want allow", d)
	}

	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 25; j++ {
				res := requestAuth(t, nil, "GET", srv.URL+"/", "203.0.113.7", "")
				if res.status != 403 || res.rejectReason != "static-cidr-block" {
					t.Errorf("unexpected decision: %+v", res)
					return
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

func mustPrefix(t *testing.T, raw string) netip.Prefix {
	t.Helper()
	prefix, err := acl.ParsePrefix(raw)
	if err != nil {
		t.Fatalf("parse prefix: %v", err)
	}
	return prefix
}

func mustAddr(t *testing.T, raw string) netip.Addr {
	t.Helper()
	parsed, err := acl.ParseTarget(raw)
	if err != nil {
		t.Fatalf("parse addr: %v", err)
	}
	return parsed.Addr()
}
