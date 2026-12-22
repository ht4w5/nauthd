package app

import (
	"context"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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

func startSeamWithLogger(t *testing.T, cfg *config.Config, logger zerolog.Logger) *httptest.Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	handler, err := newHandlerContext(ctx, cfg, logger)
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func startSeam(t *testing.T, cfg *config.Config) *httptest.Server {
	t.Helper()
	return startSeamWithLogger(t, cfg, zerolog.Nop())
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

func parsePrometheusText(t *testing.T, body string) map[string]float64 {
	t.Helper()
	samples, err := parsePrometheusSamples(body)
	if err != nil {
		t.Fatal(err)
	}
	return samples
}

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
	return startSeamWithLogger(t, cfg, logger), buf
}

type runningApp struct {
	baseURL string
	stderr  *syncBuffer
	cancel  context.CancelFunc
	exitCh  chan int
}

func startRunServer(t *testing.T, cfgPath string, configure func(*Options)) *runningApp {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	opts := Options{
		ConfigPath: cfgPath,
		Listen:     addr,
		LogLevel:   "info",
		LogFormat:  "json",
	}
	if configure != nil {
		configure(&opts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- Run(ctx, opts, stdout, stderr)
	}()
	app := &runningApp{
		baseURL: "http://" + addr,
		stderr:  stderr,
		cancel:  cancel,
		exitCh:  exitCh,
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		select {
		case code := <-exitCh:
			t.Fatalf("run exited early with code %d; stderr=%q", code, stderr.String())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return app
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start; stderr=%q", stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return addr
}

func unixInlineConfig(socketPath, serverExtra string) string {
	return fmt.Sprintf(`
server:
  listen: "unix:%s"
%slog:
  level: error
  output: stderr
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, socketPath, serverExtra)
}

func unixAdminConfig(authSocketPath, adminSocketPath, adminExtra string) string {
	return fmt.Sprintf(`
server:
  listen: "unix:%s"
log:
  level: error
  output: stderr
admin:
  listen: "unix:%s"
%ssources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, authSocketPath, adminSocketPath, adminExtra)
}

func unixHTTPClient(socketPath string) *stdhttp.Client {
	tr := &stdhttp.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &stdhttp.Client{Transport: tr}
}

func startRunUnixServer(t *testing.T, cfgPath, socketPath string, configure func(*Options)) *runningApp {
	t.Helper()
	opts := Options{
		ConfigPath: cfgPath,
		LogLevel:   "info",
		LogFormat:  "json",
	}
	if configure != nil {
		configure(&opts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- Run(ctx, opts, stdout, stderr)
	}()
	app := &runningApp{
		baseURL: "http://nauthd",
		stderr:  stderr,
		cancel:  cancel,
		exitCh:  exitCh,
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		select {
		case code := <-exitCh:
			t.Fatalf("run exited early with code %d; stderr=%q", code, stderr.String())
		default:
		}
		conn, err := net.DialTimeout("unix", socketPath, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return app
		}
		if time.Now().After(deadline) {
			t.Fatalf("unix server did not start; stderr=%q", stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func writeStaleUnixSocket(t *testing.T, socketPath string) {
	t.Helper()
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen stale unix socket: %v", err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatalf("close stale unix socket: %v", err)
	}
}

type adminResult struct {
	status      int
	contentType string
	allow       string
	body        string
}

func requestAdmin(t *testing.T, method, url string) adminResult {
	t.Helper()
	return requestAdminWithClient(t, stdhttp.DefaultClient, method, url)
}

func requestAdminWithClient(t *testing.T, client *stdhttp.Client, method, url string) adminResult {
	t.Helper()
	req, err := stdhttp.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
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
	return adminResult{
		status:      resp.StatusCode,
		contentType: resp.Header.Get("Content-Type"),
		allow:       resp.Header.Get("Allow"),
		body:        string(rawBody),
	}
}

func (a *runningApp) stop(t *testing.T) {
	t.Helper()
	stdhttp.DefaultClient.CloseIdleConnections()
	a.cancel()
	select {
	case code := <-a.exitCh:
		if code != 0 {
			t.Fatalf("run exit code = %d, want 0; stderr=%q", code, a.stderr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not exit on context cancellation")
	}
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

func TestAuthEndpointDecisionsOverUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "nauthd.sock")
	cfgPath := writeConfig(t, unixInlineConfig(socketPath, ""))
	app := startRunUnixServer(t, cfgPath, socketPath, nil)
	client := unixHTTPClient(socketPath)
	t.Cleanup(client.CloseIdleConnections)

	tcp := startSeam(t, loadConfig(t, inlineCIDRConfig))

	tests := []struct {
		name       string
		ip         string
		wantStatus int
		wantReason string
	}{
		{name: "allow", ip: "198.51.100.7", wantStatus: 200},
		{name: "deny", ip: "203.0.113.42", wantStatus: 403, wantReason: "static-cidr-block"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := requestAuth(t, client, "GET", app.baseURL+"/", tt.ip, "")
			want := requestAuth(t, nil, "GET", tcp.URL+"/", tt.ip, "")
			if got.status != tt.wantStatus || got.status != want.status {
				t.Fatalf("status = %d (TCP %d), want %d", got.status, want.status, tt.wantStatus)
			}
			if tt.wantStatus == 403 {
				if got.rejectReason != tt.wantReason {
					t.Fatalf("reject reason = %q, want %q", got.rejectReason, tt.wantReason)
				}
				if len(got.reasonValues) != 1 {
					t.Fatalf("Reject reason values = %v, want exactly one", got.reasonValues)
				}
				if got.rejectReason != want.rejectReason || len(got.reasonValues) != len(want.reasonValues) {
					t.Fatalf("unix rejection = %q/%v, TCP = %q/%v; want identical", got.rejectReason, got.reasonValues, want.rejectReason, want.reasonValues)
				}
			} else if len(got.reasonValues) != 0 || got.rejectReason != "" {
				t.Fatalf("allowed response has Reject reason %v", got.reasonValues)
			}
			if got.body != "" || got.body != want.body {
				t.Fatalf("body = %q (TCP %q), want empty", got.body, want.body)
			}
		})
	}

	app.stop(t)
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after graceful shutdown: err=%v", err)
	}
}

func TestAdminEndpointsOverUnixSocket(t *testing.T) {
	dir := t.TempDir()
	authSocket := filepath.Join(dir, "auth.sock")
	adminSocket := filepath.Join(dir, "admin.sock")
	cfgPath := writeConfig(t, unixAdminConfig(authSocket, adminSocket, ""))
	app := startRunUnixServer(t, cfgPath, authSocket, nil)
	client := unixHTTPClient(adminSocket)
	t.Cleanup(client.CloseIdleConnections)

	metricsRes := requestAdminWithClient(t, client, "GET", "http://nauthd/metrics")
	if metricsRes.status != 200 {
		t.Fatalf("GET /metrics status = %d, want 200; body=%q", metricsRes.status, metricsRes.body)
	}
	if !strings.HasPrefix(metricsRes.contentType, "text/plain") {
		t.Fatalf("GET /metrics Content-Type = %q, want text/plain Prometheus exposition", metricsRes.contentType)
	}
	for _, want := range []string{"\ngo_goroutines ", "\nprocess_resident_memory_bytes "} {
		if !strings.Contains(metricsRes.body, want) {
			t.Fatalf("GET /metrics body missing %q:\n%s", want, metricsRes.body)
		}
	}

	rulesetRes := requestAdminWithClient(t, client, "GET", "http://nauthd/ruleset")
	if rulesetRes.status != 200 {
		t.Fatalf("GET /ruleset status = %d, want 200; body=%q", rulesetRes.status, rulesetRes.body)
	}
	if rulesetRes.contentType != "application/json" {
		t.Fatalf("GET /ruleset Content-Type = %q, want application/json", rulesetRes.contentType)
	}
	dump := decodeDump(t, rulesetRes)
	if len(dump.Rules) != 1 || dump.Rules[0].Kind != "cidr" || dump.Rules[0].Target != "203.0.113.0/24" ||
		len(dump.Rules[0].Reasons) != 1 || dump.Rules[0].Reasons[0] != "static-cidr-block" {
		t.Fatalf("GET /ruleset rules = %#v, want one static-cidr-block rule", dump.Rules)
	}
	if dump.MaxRejectReasonBytes != 2048 {
		t.Fatalf("GET /ruleset max_reject_reason_bytes = %d, want 2048", dump.MaxRejectReasonBytes)
	}

	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"} {
		for _, path := range []string{"/metrics", "/ruleset"} {
			t.Run("method "+method+" "+path, func(t *testing.T) {
				res := requestAdminWithClient(t, client, method, "http://nauthd"+path)
				if res.status != 405 {
					t.Fatalf("%s %s status = %d, want 405; body=%q", method, path, res.status, res.body)
				}
				if res.allow != "GET" {
					t.Fatalf("%s %s Allow = %q, want GET", method, path, res.allow)
				}
			})
		}
	}
	for _, path := range []string{"/", "/unknown", "/metrics/extra", "/metrics/", "/ruleset/", "/ruleset/extra"} {
		t.Run("path "+path, func(t *testing.T) {
			res := requestAdminWithClient(t, client, "GET", "http://nauthd"+path)
			if res.status != 404 {
				t.Fatalf("GET %s status = %d, want 404; body=%q", path, res.status, res.body)
			}
		})
	}

	app.stop(t)
}

func TestAdminUnixSocketModeAfterBindAndShutdownRemovesBothSockets(t *testing.T) {
	tests := []struct {
		name       string
		adminExtra string
		wantPerm   os.FileMode
	}{
		{name: "default 0660", adminExtra: "", wantPerm: 0o660},
		{name: "configured 0600", adminExtra: "  socket_mode: \"0600\"\n", wantPerm: 0o600},
		{name: "configured 0666", adminExtra: "  socket_mode: \"0666\"\n", wantPerm: 0o666},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			authSocket := filepath.Join(dir, "auth.sock")
			adminSocket := filepath.Join(dir, "admin.sock")
			cfgPath := writeConfig(t, unixAdminConfig(authSocket, adminSocket, tt.adminExtra))
			app := startRunUnixServer(t, cfgPath, authSocket, nil)

			for _, socketPath := range []string{authSocket, adminSocket} {
				fi, err := os.Lstat(socketPath)
				if err != nil {
					t.Fatalf("stat %s: %v", socketPath, err)
				}
				if fi.Mode()&os.ModeSocket == 0 {
					t.Fatalf("%s mode type = %v, want Unix socket", socketPath, fi.Mode())
				}
			}
			adminFi, err := os.Lstat(adminSocket)
			if err != nil {
				t.Fatalf("stat admin socket: %v", err)
			}
			if got := adminFi.Mode().Perm(); got != tt.wantPerm {
				t.Fatalf("admin socket permissions = %04o, want %04o", got, tt.wantPerm)
			}

			client := unixHTTPClient(adminSocket)
			res := requestAdminWithClient(t, client, "GET", "http://nauthd/metrics")
			client.CloseIdleConnections()
			if res.status != 200 {
				t.Fatalf("GET /metrics over admin socket status = %d, want 200", res.status)
			}

			app.stop(t)
			for _, socketPath := range []string{authSocket, adminSocket} {
				if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
					t.Fatalf("socket %s still exists after graceful shutdown: err=%v", socketPath, err)
				}
			}
		})
	}
}

func TestAdminUnixSocketRecoversStalePath(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, path string)
	}{
		{
			name: "dead socket file",
			prepare: func(t *testing.T, path string) {
				writeStaleUnixSocket(t, path)
			},
		},
		{
			name: "non-socket file",
			prepare: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
					t.Fatalf("write non-socket file: %v", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			authSocket := filepath.Join(dir, "auth.sock")
			adminSocket := filepath.Join(dir, "admin.sock")
			tt.prepare(t, adminSocket)
			before, err := os.Lstat(adminSocket)
			if err != nil {
				t.Fatalf("stat stale admin path: %v", err)
			}
			cfgPath := writeConfig(t, unixAdminConfig(authSocket, adminSocket, ""))
			app := startRunUnixServer(t, cfgPath, authSocket, nil)

			after, err := os.Lstat(adminSocket)
			if err != nil {
				t.Fatalf("stat rebound admin socket: %v", err)
			}
			if after.Mode()&os.ModeSocket == 0 {
				t.Fatalf("admin path mode type after recovery = %v, want Unix socket", after.Mode())
			}
			if os.SameFile(before, after) {
				t.Fatal("stale admin path was not replaced with a newly bound socket")
			}

			client := unixHTTPClient(adminSocket)
			res := requestAdminWithClient(t, client, "GET", "http://nauthd/metrics")
			client.CloseIdleConnections()
			if res.status != 200 || !strings.Contains(res.body, "go_goroutines ") {
				t.Fatalf("GET /metrics over recovered admin socket status=%d body=%q, want 200 metrics", res.status, res.body)
			}

			app.stop(t)
			for _, socketPath := range []string{authSocket, adminSocket} {
				if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
					t.Fatalf("socket %s still exists after graceful shutdown: err=%v", socketPath, err)
				}
			}
		})
	}
}

func TestAdminUnixSocketRefusesLiveListener(t *testing.T) {
	dir := t.TempDir()
	authSocket := filepath.Join(dir, "auth.sock")
	adminSocket := filepath.Join(dir, "admin.sock")
	logPath := filepath.Join(dir, "nauthd.log")
	live, err := net.Listen("unix", adminSocket)
	if err != nil {
		t.Fatalf("listen live admin unix socket: %v", err)
	}
	live.(*net.UnixListener).SetUnlinkOnClose(false)
	t.Cleanup(func() {
		_ = live.Close()
		_ = os.Remove(adminSocket)
	})
	before, err := os.Lstat(adminSocket)
	if err != nil {
		t.Fatalf("stat live admin socket: %v", err)
	}

	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "unix:%s"
log:
  level: info
  output: %q
admin:
  listen: "unix:%s"
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, authSocket, logPath, adminSocket))
	app := startRunUnixServer(t, cfgPath, authSocket, nil)

	authClient := unixHTTPClient(authSocket)
	authRes := requestAuth(t, authClient, "GET", app.baseURL+"/", "203.0.113.5", "")
	authClient.CloseIdleConnections()
	if authRes.status != 403 || authRes.rejectReason != "static-cidr-block" || authRes.body != "" {
		t.Fatalf("auth over unix socket = %+v, want 403 static-cidr-block and empty body", authRes)
	}

	after, err := os.Lstat(adminSocket)
	if err != nil {
		t.Fatalf("stat live admin socket after admin bind failure: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("live admin listener socket file was replaced or removed")
	}
	conn, err := net.DialTimeout("unix", adminSocket, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("live admin listener no longer accepts connections: %v", err)
	}
	_ = conn.Close()

	app.stop(t)
	if _, err := os.Stat(authSocket); !os.IsNotExist(err) {
		t.Fatalf("auth socket still exists after graceful shutdown: err=%v", err)
	}
	if _, err := os.Lstat(adminSocket); err != nil {
		t.Fatalf("live admin socket was removed by failed admin startup: %v", err)
	}

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	logs := string(logData)
	for _, want := range []string{`"level":"error"`, `"message":"admin listen failed"`, adminSocket, "live"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log missing %q: %q", want, logs)
		}
	}
	events := parseLogEvents(t, logs)
	starts := findLogEvents(events, "starting nauthd")
	if len(starts) != 1 {
		t.Fatalf("starting nauthd events = %d, want 1; logs=%s", len(starts), logs)
	}
	if got := starts[0]["admin.listen"]; got != "unix:"+adminSocket {
		t.Fatalf("startup summary admin.listen = %v, want configured %q; logs=%s", got, "unix:"+adminSocket, logs)
	}
	if got := starts[0]["admin.socket_mode"]; got != "0660" {
		t.Fatalf("startup summary admin.socket_mode = %v, want 0660; logs=%s", got, logs)
	}
}

func TestAdminUnixSocketBindFailureKeepsAuthServing(t *testing.T) {
	dir := t.TempDir()
	authSocket := filepath.Join(dir, "auth.sock")
	missingDir := filepath.Join(dir, "missing")
	adminSocket := filepath.Join(missingDir, "admin.sock")
	logPath := filepath.Join(dir, "nauthd.log")
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "unix:%s"
log:
  level: info
  output: %q
admin:
  listen: "unix:%s"
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, authSocket, logPath, adminSocket))
	app := startRunUnixServer(t, cfgPath, authSocket, nil)

	authClient := unixHTTPClient(authSocket)
	authRes := requestAuth(t, authClient, "GET", app.baseURL+"/", "203.0.113.5", "")
	authClient.CloseIdleConnections()
	if authRes.status != 403 || authRes.rejectReason != "static-cidr-block" || authRes.body != "" {
		t.Fatalf("auth over unix socket = %+v, want 403 static-cidr-block and empty body", authRes)
	}

	app.stop(t)
	if _, err := os.Stat(authSocket); !os.IsNotExist(err) {
		t.Fatalf("auth socket still exists after graceful shutdown: err=%v", err)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("missing socket parent directory was created: err=%v", err)
	}

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	logs := string(logData)
	for _, want := range []string{`"level":"error"`, `"message":"admin listen failed"`, adminSocket} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log missing %q: %q", want, logs)
		}
	}
	events := parseLogEvents(t, logs)
	starts := findLogEvents(events, "starting nauthd")
	if len(starts) != 1 {
		t.Fatalf("starting nauthd events = %d, want 1; logs=%s", len(starts), logs)
	}
	if got := starts[0]["admin.listen"]; got != "unix:"+adminSocket {
		t.Fatalf("startup summary admin.listen = %v, want configured %q; logs=%s", got, "unix:"+adminSocket, logs)
	}
	if got := starts[0]["admin.socket_mode"]; got != "0660" {
		t.Fatalf("startup summary admin.socket_mode = %v, want 0660; logs=%s", got, logs)
	}
}

func TestAdminUnixSocketStartupLogShowsPathAndMode(t *testing.T) {
	tests := []struct {
		name       string
		adminExtra string
		wantMode   string
	}{
		{name: "default mode", adminExtra: "", wantMode: "0660"},
		{name: "configured mode", adminExtra: "  socket_mode: \"0600\"\n", wantMode: "0600"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			authSocket := filepath.Join(dir, "auth.sock")
			adminSocket := filepath.Join(dir, "admin.sock")
			logPath := filepath.Join(dir, "nauthd.log")
			cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "unix:%s"
log:
  level: info
  output: %q
admin:
  listen: "unix:%s"
%ssources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, authSocket, logPath, adminSocket, tt.adminExtra))
			app := startRunUnixServer(t, cfgPath, authSocket, nil)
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
			if got := starts[0]["admin.listen"]; got != adminSocket {
				t.Fatalf("startup admin.listen = %v, want %q", got, adminSocket)
			}
			if got := starts[0]["admin.socket_mode"]; got != tt.wantMode {
				t.Fatalf("startup admin.socket_mode = %v, want %s", got, tt.wantMode)
			}
			if got := starts[0]["listen"]; got != authSocket {
				t.Fatalf("startup listen = %v, want %q", got, authSocket)
			}
			if got := starts[0]["socket_mode"]; got != "0660" {
				t.Fatalf("startup socket_mode = %v, want 0660", got)
			}
		})
	}
}

func TestUnixSocketModeAfterBind(t *testing.T) {
	tests := []struct {
		name        string
		serverExtra string
		wantPerm    os.FileMode
	}{
		{name: "default 0660", serverExtra: "", wantPerm: 0o660},
		{name: "configured 0600", serverExtra: "  socket_mode: \"0600\"\n", wantPerm: 0o600},
		{name: "configured 0666", serverExtra: "  socket_mode: \"0666\"\n", wantPerm: 0o666},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "nauthd.sock")
			cfgPath := writeConfig(t, unixInlineConfig(socketPath, tt.serverExtra))
			app := startRunUnixServer(t, cfgPath, socketPath, nil)

			fi, err := os.Lstat(socketPath)
			if err != nil {
				t.Fatalf("stat socket: %v", err)
			}
			if fi.Mode()&os.ModeSocket == 0 {
				t.Fatalf("socket mode type = %v, want Unix socket", fi.Mode())
			}
			if got := fi.Mode().Perm(); got != tt.wantPerm {
				t.Fatalf("socket permissions = %04o, want %04o", got, tt.wantPerm)
			}
			app.stop(t)
			if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
				t.Fatalf("socket still exists after graceful shutdown: err=%v", err)
			}
		})
	}
}

func TestUnixSocketRecoversStalePath(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, path string)
	}{
		{
			name: "dead socket file",
			prepare: func(t *testing.T, path string) {
				writeStaleUnixSocket(t, path)
			},
		},
		{
			name: "non-socket file",
			prepare: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
					t.Fatalf("write non-socket file: %v", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "nauthd.sock")
			tt.prepare(t, socketPath)
			before, err := os.Lstat(socketPath)
			if err != nil {
				t.Fatalf("stat stale path: %v", err)
			}
			cfgPath := writeConfig(t, unixInlineConfig(socketPath, ""))
			app := startRunUnixServer(t, cfgPath, socketPath, nil)

			after, err := os.Lstat(socketPath)
			if err != nil {
				t.Fatalf("stat rebound socket: %v", err)
			}
			if after.Mode()&os.ModeSocket == 0 {
				t.Fatalf("mode type after recovery = %v, want Unix socket", after.Mode())
			}
			if os.SameFile(before, after) {
				t.Fatal("stale path was not replaced with a newly bound socket")
			}

			client := unixHTTPClient(socketPath)
			t.Cleanup(client.CloseIdleConnections)
			res := requestAuth(t, client, "GET", app.baseURL+"/", "203.0.113.5", "")
			if res.status != 403 || res.rejectReason != "static-cidr-block" || len(res.reasonValues) != 1 || res.body != "" {
				t.Fatalf("auth result = %+v, want 403 with one static-cidr-block reason and empty body", res)
			}
			app.stop(t)
			if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
				t.Fatalf("socket still exists after graceful shutdown: err=%v", err)
			}
		})
	}
}

func TestUnixSocketRefusesLiveListener(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "nauthd.sock")
	live, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen live unix socket: %v", err)
	}
	t.Cleanup(func() { _ = live.Close() })

	before, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("stat live socket: %v", err)
	}
	cfgPath := writeConfig(t, unixInlineConfig(socketPath, ""))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	code := Run(ctx, Options{ConfigPath: cfgPath, LogLevel: "error", LogFormat: "json"}, stdout, stderr)
	if code != 1 {
		t.Fatalf("run exit code = %d, want 1; stderr=%q", code, stderr.String())
	}
	if ctx.Err() != nil {
		t.Fatalf("run did not refuse promptly: ctx err=%v", ctx.Err())
	}
	for _, want := range []string{socketPath, "live"} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("stderr = %q, want it to mention %q", stderr.String(), want)
		}
	}

	after, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("stat live socket after refusal: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("live listener socket file was replaced or removed")
	}
	conn, err := net.DialTimeout("unix", socketPath, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("live listener no longer accepts connections: %v", err)
	}
	_ = conn.Close()
}

func TestUnixSocketShutdownPreservesReplacementSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "nauthd.sock")
	cfgPath := writeConfig(t, unixInlineConfig(socketPath, ""))
	app := startRunUnixServer(t, cfgPath, socketPath, nil)

	original, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("stat original socket: %v", err)
	}
	if err := os.Remove(socketPath); err != nil {
		t.Fatalf("remove original path: %v", err)
	}
	replacement, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen replacement socket: %v", err)
	}
	replacement.(*net.UnixListener).SetUnlinkOnClose(false)
	t.Cleanup(func() {
		_ = replacement.Close()
		_ = os.Remove(socketPath)
	})
	replacementFi, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("stat replacement socket: %v", err)
	}
	if os.SameFile(original, replacementFi) {
		t.Fatal("replacement socket unexpectedly has the original inode")
	}

	app.stop(t)

	after, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("replacement socket was removed by old instance shutdown: %v", err)
	}
	if !os.SameFile(replacementFi, after) {
		t.Fatal("replacement socket was replaced during old instance shutdown")
	}
	conn, err := net.DialTimeout("unix", socketPath, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("replacement socket does not accept connections after old shutdown: %v", err)
	}
	_ = conn.Close()
}

func TestUnixSocketStartupLogShowsPathAndMode(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "nauthd.sock")
	logPath := filepath.Join(dir, "nauthd.log")
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "unix:%s"
log:
  level: info
  output: %q
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, socketPath, logPath))
	app := startRunUnixServer(t, cfgPath, socketPath, nil)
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
	if got := starts[0]["listen"]; got != socketPath {
		t.Fatalf("startup listen = %v, want socket path %q", got, socketPath)
	}
	if got := starts[0]["socket_mode"]; got != "0660" {
		t.Fatalf("startup socket_mode = %v, want 0660", got)
	}
}

func TestRunListenOverrideAcceptsUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "nauthd.sock")
	cfgPath := writeConfig(t, unixInlineConfig(filepath.Join(t.TempDir(), "unused.sock"), ""))
	app := startRunUnixServer(t, cfgPath, socketPath, func(opts *Options) {
		opts.Listen = "unix:" + socketPath
	})
	client := unixHTTPClient(socketPath)
	t.Cleanup(client.CloseIdleConnections)
	res := requestAuth(t, client, "GET", app.baseURL+"/", "203.0.113.5", "")
	if res.status != 403 || res.rejectReason != "static-cidr-block" || res.body != "" {
		t.Fatalf("auth result = %+v, want 403 static-cidr-block and empty body", res)
	}
	app.stop(t)
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after graceful shutdown: err=%v", err)
	}
}

func TestRunListenOverrideRejectsInvalidUnixPath(t *testing.T) {
	cfgPath := writeConfig(t, inlineCIDRConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	code := Run(ctx, Options{
		ConfigPath: cfgPath,
		Listen:     "unix:relative.sock",
		LogLevel:   "error",
		LogFormat:  "json",
	}, stdout, stderr)
	if code != 1 {
		t.Fatalf("run exit code = %d, want 1; stderr=%q", code, stderr.String())
	}
	for _, want := range []string{"unix", "absolute"} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("stderr = %q, want it to mention %q", stderr.String(), want)
		}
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

func TestAdminMetricsEndpointServesPrometheusText(t *testing.T) {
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

	res := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics")
	if res.status != 200 {
		t.Fatalf("GET /metrics status = %d, want 200; body=%q", res.status, res.body)
	}
	if !strings.HasPrefix(res.contentType, "text/plain") {
		t.Fatalf("GET /metrics Content-Type = %q, want text/plain Prometheus exposition", res.contentType)
	}
	for _, want := range []string{
		"# HELP go_memstats_alloc_bytes\n",
		"# TYPE go_memstats_alloc_bytes gauge",
		"# HELP go_goroutines\n",
		"# TYPE go_goroutines gauge",
		"# HELP process_resident_memory_bytes\n",
		"# TYPE process_resident_memory_bytes gauge",
		"\ngo_goroutines ",
		"\nprocess_resident_memory_bytes ",
	} {
		if !strings.Contains(res.body, want) {
			t.Fatalf("GET /metrics body missing %q:\n%s", want, res.body)
		}
	}

	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"} {
		t.Run("method "+method, func(t *testing.T) {
			res := requestAdmin(t, method, "http://"+adminAddr+"/metrics")
			if res.status != 405 {
				t.Fatalf("%s /metrics status = %d, want 405; body=%q", method, res.status, res.body)
			}
		})
	}
	for _, path := range []string{"/", "/unknown", "/metrics/extra", "/metrics/"} {
		t.Run("path "+path, func(t *testing.T) {
			res := requestAdmin(t, "GET", "http://"+adminAddr+path)
			if res.status != 404 {
				t.Fatalf("GET %s status = %d, want 404; body=%q", path, res.status, res.body)
			}
		})
	}

	app.stop(t)
}

func TestRunAdminListenerDisabledByDefault(t *testing.T) {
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
	res := requestAuth(t, nil, "GET", app.baseURL+"/", "203.0.113.5", "")
	if res.status != 403 || res.rejectReason != "static-cidr-block" {
		t.Fatalf("auth status=%d reason=%q, want 403 static-cidr-block", res.status, res.rejectReason)
	}
	app.stop(t)

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if strings.Contains(string(logData), "admin") {
		t.Fatalf("log mentions admin while listener disabled: %q", string(logData))
	}
}

func TestAdminBindFailureLogsErrorAndAuthKeepsServing(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = occupied.Close() })
	adminAddr := occupied.Addr().String()
	logPath := filepath.Join(t.TempDir(), "nauthd.log")
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: info
  output: %q
admin:
  listen: %q
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, logPath, adminAddr))
	app := startRunServer(t, cfgPath, nil)
	res := requestAuth(t, nil, "GET", app.baseURL+"/", "203.0.113.5", "")
	if res.status != 403 || res.rejectReason != "static-cidr-block" {
		t.Fatalf("auth status=%d reason=%q, want 403 static-cidr-block", res.status, res.rejectReason)
	}
	app.stop(t)

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	logs := string(logData)
	for _, want := range []string{`"level":"error"`, `"message":"admin listen failed"`, adminAddr} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log missing %q: %q", want, logs)
		}
	}
	events := parseLogEvents(t, logs)
	starts := findLogEvents(events, "starting nauthd")
	if len(starts) != 1 {
		t.Fatalf("starting nauthd events = %d, want 1; logs=%s", len(starts), logs)
	}
	if got := starts[0]["admin.listen"]; got != adminAddr {
		t.Fatalf("startup summary admin.listen = %v, want configured %q; logs=%s", got, adminAddr, logs)
	}
}

func TestServeAdminLogsServeError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	buf := &syncBuffer{}
	logger := zerolog.New(buf).Level(zerolog.ErrorLevel)
	serveAdmin(context.Background(), ln, &stdhttp.Server{Handler: stdhttp.NotFoundHandler()}, logger)
	logs := buf.String()
	for _, want := range []string{`"level":"error"`, `"message":"admin server failed"`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log missing %q: %q", want, logs)
		}
	}
}

func TestAdminListenerShutsDownWithMainServer(t *testing.T) {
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
	if res := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics"); res.status != 200 {
		t.Fatalf("GET /metrics before shutdown status = %d, want 200", res.status)
	}
	app.stop(t)

	conn, err := net.DialTimeout("tcp", adminAddr, 100*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("admin listener still accepting connections after shutdown")
	}
}

func TestConcurrentAuthAndAdminMetricsScrapes(t *testing.T) {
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

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				res := requestAuth(t, nil, "GET", app.baseURL+"/", "203.0.113.7", "")
				if res.status != 403 || res.rejectReason != "static-cidr-block" {
					t.Errorf("unexpected auth result: %+v", res)
					return
				}
				metricsRes := requestAdmin(t, "GET", "http://"+adminAddr+"/metrics")
				if metricsRes.status != 200 || !strings.Contains(metricsRes.body, "go_goroutines ") {
					t.Errorf("unexpected metrics result: status=%d body=%q", metricsRes.status, metricsRes.body)
					return
				}
			}
		}()
	}
	wg.Wait()
	app.stop(t)
}

func TestServerServesHTTP1AndUnencryptedHTTP2(t *testing.T) {
	app := startRunServer(t, writeConfig(t, inlineCIDRConfig), nil)

	http2Protocols := new(stdhttp.Protocols)
	http2Protocols.SetUnencryptedHTTP2(true)
	http1Protocols := new(stdhttp.Protocols)
	http1Protocols.SetHTTP1(true)

	tests := []struct {
		name           string
		protocols      *stdhttp.Protocols
		wantProtoMajor int
	}{
		{name: "unencrypted HTTP/2", protocols: http2Protocols, wantProtoMajor: 2},
		{name: "HTTP/1.1", protocols: http1Protocols, wantProtoMajor: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := &stdhttp.Transport{Protocols: tt.protocols}
			defer tr.CloseIdleConnections()

			res := requestAuth(t, &stdhttp.Client{Transport: tr}, "GET", app.baseURL+"/any/path", "203.0.113.9", "")
			if res.protoMajor != tt.wantProtoMajor {
				t.Fatalf("proto major = %d, want %d", res.protoMajor, tt.wantProtoMajor)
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

	app.stop(t)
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
	res := requestAuth(t, nil, "GET", app.baseURL+"/", "203.0.113.5", "")
	if res.status != 403 || res.rejectReason != "static-cidr-block" {
		t.Fatalf("got status=%d reason=%q, want 403 static-cidr-block", res.status, res.rejectReason)
	}
	app.stop(t)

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
	handler, err := newHandlerContext(context.Background(), cfg, zerolog.Nop())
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
