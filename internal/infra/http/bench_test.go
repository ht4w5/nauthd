package http

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
)

var benchmarkSink int

func BenchmarkParseRealIPWithCategory(b *testing.B) {
	tests := []struct {
		name   string
		values []string
	}{
		{name: "IPv4", values: []string{"203.0.113.7"}},
		{name: "IPv6", values: []string{"2001:db8::1"}},
		{name: "IPv4-mapped IPv6", values: []string{"::ffff:203.0.113.7"}},
		{name: "missing", values: nil},
		{name: "malformed", values: []string{"not-an-ip"}},
		{name: "multiple", values: []string{"203.0.113.7", "203.0.113.8"}},
	}
	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			header := make(http.Header, 2)
			for _, value := range tt.values {
				header.Add(RealIPHeader, value)
			}
			b.ReportAllocs()
			var sink int
			for b.Loop() {
				_, ok, category := ParseRealIPWithCategory(header)
				sink += len(category)
				if ok {
					sink++
				}
			}
			benchmarkSink = sink
		})
	}
}

type benchmarkFixedAuthorizer struct {
	decision acl.Decision
}

func (a benchmarkFixedAuthorizer) Decide(client.Identity) acl.Decision {
	return a.decision
}

type benchmarkResponseWriter struct {
	header http.Header
	status int
}

func newBenchmarkResponseWriter() *benchmarkResponseWriter {
	return &benchmarkResponseWriter{header: make(http.Header, 2)}
}

func (w *benchmarkResponseWriter) Header() http.Header { return w.header }
func (w *benchmarkResponseWriter) WriteHeader(status int) {
	w.status = status
}
func (w *benchmarkResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *benchmarkResponseWriter) reset() {
	clear(w.header)
	w.status = 0
}

func BenchmarkHandlerServeHTTP(b *testing.B) {
	tests := []struct {
		name      string
		decision  acl.Decision
		realIP    string
		uri       string
		userAgent string
	}{
		{
			name:      "allow no bandwidth",
			decision:  acl.Allow(),
			realIP:    "203.0.113.7",
			uri:       "/app",
			userAgent: "Mozilla/5.0",
		},
		{
			name:      "allow with bandwidth",
			decision:  acl.AllowWithBandwidth(102400),
			realIP:    "203.0.113.7",
			uri:       "/media/video",
			userAgent: "Mozilla/5.0",
		},
		{
			name:      "deny",
			decision:  acl.Deny("dsl-admin-denied"),
			realIP:    "203.0.113.7",
			uri:       "/admin/users",
			userAgent: "Mozilla/5.0",
		},
		{
			name:      "invalid identity",
			decision:  acl.Allow(),
			realIP:    "not-an-ip",
			uri:       "/admin/users",
			userAgent: "Mozilla/5.0",
		},
	}

	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			req := &http.Request{Header: make(http.Header, 3)}
			req.Header.Set(RealIPHeader, tt.realIP)
			req.Header.Set(URIHeader, tt.uri)
			req.Header.Set(UserAgentHeader, tt.userAgent)
			handler := NewHandler(benchmarkFixedAuthorizer{decision: tt.decision}, nil)
			writer := newBenchmarkResponseWriter()
			var sink int
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				writer.reset()
				handler.ServeHTTP(writer, req)
				sink += writer.status + len(writer.header)
			}
			benchmarkSink = sink
		})
	}
}

func BenchmarkIdentityConstruction(b *testing.B) {
	ip := netip.MustParseAddr("203.0.113.7")
	b.ReportAllocs()
	var sink client.Identity
	for b.Loop() {
		sink = client.Identity{IP: ip, URI: "/media/video", UserAgent: "Mozilla/5.0"}
	}
	_ = sink
}
