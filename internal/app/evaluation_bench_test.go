package app

import (
	"context"
	"fmt"
	stdhttp "net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/infra/config"
)

var benchmarkEvaluationSink int

func evaluationBenchmarkConfig() string {
	var sb strings.Builder
	sb.WriteString(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
whitelist:
  cidrs:
    - "10.0.0.0/8"
sources:
  - name: large
    type: inline
    entries:
`)
	nested := []struct{ cidr, reason string }{
		{"100.0.0.0/8", "nested-08"},
		{"100.0.0.0/16", "nested-16"},
		{"100.0.0.0/20", "nested-20"},
		{"100.0.0.0/24", "nested-24"},
	}
	for _, n := range nested {
		sb.WriteString("      - cidr: \"" + n.cidr + "\"\n        reason: \"" + n.reason + "\"\n")
	}
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&sb, "      - cidr: \"100.%d.%d.0/24\"\n        reason: \"r%04d\"\n", i/256, i%256, i)
	}
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&sb, "      - user_agent: \"Agent-%d/1.0\"\n        reason: \"ua%04d\"\n", i, i)
	}
	sb.WriteString(`
policy:
  rules:
    - name: deny-admin
      filter: 'uri prefix "/admin/" and not agent keyword "trusted"'
      deny:
        reason: "dsl-admin-denied"
    - name: complex-deny
      filter: '(src 203.0.113.0/24 and uri prefix "/restricted/") or (uri prefix "/restricted/" and agent regex ''^BadBot/[0-9]+$'')'
      deny:
        reason: "dsl-restricted-denied"
    - name: throttle-media
      filter: 'uri prefix "/media/" and not src 10.0.0.0/8'
      allow:
        bandwidth: 102400
    - name: route-legacy
      filter: 'uri prefix "/legacy/"'
      goto:
        rule: legacy-deny
    - name: legacy-deny
      filter: 'uri prefix "/legacy/" and agent keyword "bad-legacy"'
      deny:
        reason: "dsl-legacy-denied"
`)
	return sb.String()
}

type benchmarkAppResponseWriter struct {
	header stdhttp.Header
	status int
}

func newBenchmarkAppResponseWriter() *benchmarkAppResponseWriter {
	return &benchmarkAppResponseWriter{header: make(stdhttp.Header, 2)}
}

func (w *benchmarkAppResponseWriter) Header() stdhttp.Header { return w.header }
func (w *benchmarkAppResponseWriter) WriteHeader(status int) { w.status = status }
func (w *benchmarkAppResponseWriter) Write(p []byte) (int, error) {
	return len(p), nil
}
func (w *benchmarkAppResponseWriter) reset() {
	clear(w.header)
	w.status = 0
}

func BenchmarkEvaluationPipeline(b *testing.B) {
	path := filepath.Join(b.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(evaluationBenchmarkConfig()), 0o600); err != nil {
		b.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		b.Fatalf("load config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler, err := newHandlerContext(ctx, cfg, zerolog.Nop())
	if err != nil {
		b.Fatalf("new handler: %v", err)
	}

	tests := []struct {
		name string
		ip   string
		uri  string
		ua   string
	}{
		{
			name: "large ruleset unmatched default allow",
			ip:   "198.51.100.1",
			uri:  "/app",
			ua:   "Mozilla/5.0",
		},
		{
			name: "whitelist skips policy",
			ip:   "10.1.2.3",
			uri:  "/admin/users",
			ua:   "BadBot/42",
		},
		{
			name: "combined deny rule skips policy",
			ip:   "100.3.231.5",
			uri:  "/media/video",
			ua:   "Agent-42/1.0",
		},
		{
			name: "policy deny",
			ip:   "198.51.100.1",
			uri:  "/admin/users",
			ua:   "Mozilla/5.0",
		},
		{
			name: "policy allow with bandwidth",
			ip:   "198.51.100.1",
			uri:  "/media/video",
			ua:   "Mozilla/5.0",
		},
		{
			name: "goto policy deny",
			ip:   "198.51.100.1",
			uri:  "/legacy/page",
			ua:   "bad-legacy",
		},
		{
			name: "invalid identity",
			ip:   "not-an-ip",
			uri:  "/admin/users",
			ua:   "Mozilla/5.0",
		},
	}

	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			req := &stdhttp.Request{Header: make(stdhttp.Header, 3)}
			req.Header.Set("Nauthd-Real-IP", tt.ip)
			req.Header.Set("Nauthd-URI", tt.uri)
			req.Header.Set("Nauthd-User-Agent", tt.ua)
			writer := newBenchmarkAppResponseWriter()
			var sink int
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				writer.reset()
				handler.ServeHTTP(writer, req)
				sink += writer.status + len(writer.header)
			}
			benchmarkEvaluationSink = sink
		})
	}
}
