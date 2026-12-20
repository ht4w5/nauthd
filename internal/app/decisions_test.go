package app

import (
	"context"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/infra/config"
)

const decisionsConfig = `
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
whitelist:
  cidrs:
    - "10.0.0.0/8"
    - "2001:db8:ffff::/48"
sources:
  - name: ua-block
    type: inline
    entries:
      - user_agent: "BadBot/1.0"
        reason: "ua-block"
      - user_agent: "badbot/1.0"
        reason: "ua-lower-block"
      - user_agent: "Mozilla/5.0 (Test)"
        reason: "ua-space-block"
  - name: ip-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "ip-block"
      - cidr: "10.0.0.0/8"
        reason: "private-deny"
      - cidr: "2001:db8::/32"
        reason: "v6-block"
`

func TestAuthEndpointInlineUserAgentDecisionsAndWhitelist(t *testing.T) {
	srv := startSeam(t, loadConfig(t, decisionsConfig))

	tests := []struct {
		name       string
		ip         string
		ua         string
		wantStatus int
		wantReason string
	}{
		{name: "unmatched client allows", ip: "198.51.100.7", ua: "", wantStatus: 200},
		{name: "exact UA denies", ip: "198.51.100.7", ua: "BadBot/1.0", wantStatus: 403, wantReason: "ua-block"},
		{name: "lowercase UA target denies exact lowercase", ip: "198.51.100.7", ua: "badbot/1.0", wantStatus: 403, wantReason: "ua-lower-block"},
		{name: "UA matching is case-sensitive", ip: "198.51.100.7", ua: "BADBOT/1.0", wantStatus: 200},
		{name: "UA must match exactly", ip: "198.51.100.7", ua: "BadBot/1.0x", wantStatus: 200},
		{name: "UA with spaces matches exact", ip: "198.51.100.7", ua: "Mozilla/5.0 (Test)", wantStatus: 403, wantReason: "ua-space-block"},
		{name: "UA with spaces is not a substring match", ip: "198.51.100.7", ua: "Mozilla/5.0", wantStatus: 200},
		{name: "missing UA still applies IP rule", ip: "203.0.113.5", ua: "", wantStatus: 403, wantReason: "ip-block"},
		{name: "overlapping IP and UA rules union reasons sorted", ip: "203.0.113.5", ua: "BadBot/1.0", wantStatus: 403, wantReason: "ip-block:ua-block"},
		{name: "overlapping IPv6 and UA rules union reasons sorted", ip: "2001:db8:1::1", ua: "BadBot/1.0", wantStatus: 403, wantReason: "ua-block:v6-block"},
		{name: "whitelist beats IP and UA deny rules", ip: "10.0.0.5", ua: "BadBot/1.0", wantStatus: 200},
		{name: "whitelist beats IP deny rule without UA", ip: "10.0.0.5", ua: "", wantStatus: 200},
		{name: "IPv4-mapped IPv6 whitelist beats deny rules", ip: "::ffff:10.0.0.5", ua: "BadBot/1.0", wantStatus: 200},
		{name: "IPv6 whitelist beats IP and UA deny rules", ip: "2001:db8:ffff::1", ua: "BadBot/1.0", wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, tt.ua)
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

const unionConfig = `
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
sources:
  - name: source-a
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "zeta"
      - cidr: "203.0.113.0/24"
        reason: "zeta"
      - cidr: "203.0.113.0/25"
        reason: "alpha"
      - user_agent: "SharedBot/1.0"
        reason: "alpha"
      - user_agent: "SharedBot/1.0"
        reason: "beta"
  - name: source-b
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "zeta"
      - cidr: "203.0.113.0/26"
        reason: "middle"
      - cidr: "203.0.113.70/32"
        reason: "alpha"
      - cidr: "198.51.100.0/24"
        reason: "other-ip"
      - user_agent: "SharedBot/1.0"
        reason: "gamma"
`

func TestAuthEndpointAdditiveReasonUnionDeduplicatesAndSorts(t *testing.T) {
	srv := startSeam(t, loadConfig(t, unionConfig))

	tests := []struct {
		name       string
		ip         string
		ua         string
		wantReason string
	}{
		{
			name:       "nested CIDRs across sources plus UA rules",
			ip:         "203.0.113.3",
			ua:         "SharedBot/1.0",
			wantReason: "alpha:beta:gamma:middle:zeta",
		},
		{
			name:       "duplicate /32 reason deduplicates with parent CIDR and UA",
			ip:         "203.0.113.70",
			ua:         "SharedBot/1.0",
			wantReason: "alpha:beta:gamma:zeta",
		},
		{
			name:       "nested CIDR rules without UA",
			ip:         "203.0.113.3",
			ua:         "",
			wantReason: "alpha:middle:zeta",
		},
		{
			name:       "duplicate CIDR reasons deduplicate",
			ip:         "203.0.113.70",
			ua:         "OtherBot/1.0",
			wantReason: "alpha:zeta",
		},
		{
			name:       "UA rules with unmatched IP",
			ip:         "192.0.2.9",
			ua:         "SharedBot/1.0",
			wantReason: "alpha:beta:gamma",
		},
		{
			name:       "UA matching remains case-sensitive across sources",
			ip:         "198.51.100.9",
			ua:         "sharedbot/1.0",
			wantReason: "other-ip",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, tt.ua)
			if res.status != 403 {
				t.Fatalf("status = %d, want 403 (reason %q)", res.status, res.rejectReason)
			}
			if res.rejectReason != tt.wantReason {
				t.Fatalf("reject reason = %q, want %q", res.rejectReason, tt.wantReason)
			}
		})
	}
}

func capReason(ch string) string {
	return strings.Repeat(ch, 256)
}

func reasonCapConfig(maxBytes int) string {
	return fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
  max_reject_reason_bytes: %d
log:
  level: error
  output: stderr
sources:
  - name: cap-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: %q
      - cidr: "203.0.113.0/25"
        reason: %q
      - cidr: "203.0.113.1/32"
        reason: %q
      - user_agent: "CapBot/1.0"
        reason: %q
`, maxBytes, capReason("a"), capReason("m"), capReason("z"), capReason("i"))
}

func TestAuthEndpointRejectReasonByteCap(t *testing.T) {
	two := capReason("a") + ":" + capReason("i")
	three := two + ":" + capReason("m")
	four := three + ":" + capReason("z")
	tests := []struct {
		name       string
		maxBytes   int
		ua         string
		wantReason string
	}{
		{name: "cap equal to first reason keeps first reason", maxBytes: 256, ua: "CapBot/1.0", wantReason: capReason("a")},
		{name: "cap excludes second reason", maxBytes: 512, ua: "CapBot/1.0", wantReason: capReason("a")},
		{name: "cap fits two reasons exactly", maxBytes: 513, ua: "CapBot/1.0", wantReason: two},
		{name: "cap drops third reason whole", maxBytes: 769, ua: "CapBot/1.0", wantReason: two},
		{name: "cap fits three reasons exactly", maxBytes: 770, ua: "CapBot/1.0", wantReason: three},
		{name: "cap drops fourth reason whole", maxBytes: 1026, ua: "CapBot/1.0", wantReason: three},
		{name: "cap fits all four reasons exactly", maxBytes: 1027, ua: "CapBot/1.0", wantReason: four},
		{name: "IP-only reasons obey cap", maxBytes: 513, ua: "", wantReason: capReason("a") + ":" + capReason("m")},
		{name: "default cap generous", maxBytes: 2048, ua: "CapBot/1.0", wantReason: four},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := startSeam(t, loadConfig(t, reasonCapConfig(tt.maxBytes)))
			res := requestAuth(t, nil, "GET", srv.URL+"/", "203.0.113.1", tt.ua)
			if res.status != 403 {
				t.Fatalf("status = %d, want 403 (reason %q)", res.status, res.rejectReason)
			}
			if res.rejectReason != tt.wantReason {
				t.Fatalf("reject reason = %q, want %q", res.rejectReason, tt.wantReason)
			}
		})
	}
}

func largeDecisionConfig() string {
	var sb strings.Builder
	sb.WriteString(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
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
		fmt.Fprintf(&sb, "      - cidr: %q\n        reason: %q\n", n.cidr, n.reason)
	}
	for i := 0; i < 1000; i++ {
		cidr := fmt.Sprintf("100.%d.%d.0/24", i/256, i%256)
		reason := fmt.Sprintf("r%04d", i)
		fmt.Fprintf(&sb, "      - cidr: %q\n        reason: %q\n", cidr, reason)
	}
	for i := 0; i < 500; i++ {
		ua := fmt.Sprintf("Agent-%d/1.0", i)
		reason := fmt.Sprintf("ua%04d", i)
		fmt.Fprintf(&sb, "      - user_agent: %q\n        reason: %q\n", ua, reason)
	}
	return sb.String()
}

func TestAuthEndpointLargeOverlappingRuleset(t *testing.T) {
	srv := startSeam(t, loadConfig(t, largeDecisionConfig()))

	tests := []struct {
		name       string
		ip         string
		ua         string
		wantStatus int
		wantReason string
	}{
		{
			name:       "nested prefixes and UA union",
			ip:         "100.0.0.7",
			ua:         "Agent-42/1.0",
			wantStatus: 403,
			wantReason: "nested-08:nested-16:nested-20:nested-24:r0000:ua0042",
		},
		{
			name:       "/8 and distinct /24 among many rules",
			ip:         "100.3.231.5",
			ua:         "UnknownBot/1.0",
			wantStatus: 403,
			wantReason: "nested-08:r0999",
		},
		{
			name:       "only UA matches among many rules",
			ip:         "192.0.2.1",
			ua:         "Agent-499/1.0",
			wantStatus: 403,
			wantReason: "ua0499",
		},
		{
			name:       "UA matching stays exact at scale",
			ip:         "192.0.2.1",
			ua:         "agent-499/1.0",
			wantStatus: 200,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, tt.ua)
			if res.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d (reason %q)", res.status, tt.wantStatus, res.rejectReason)
			}
			if tt.wantStatus == 403 && res.rejectReason != tt.wantReason {
				t.Fatalf("reject reason = %q, want %q", res.rejectReason, tt.wantReason)
			}
		})
	}

	t.Run("repeated lookups over large ruleset stay bounded", func(t *testing.T) {
		const requests = 300
		start := time.Now()
		for i := 0; i < requests; i++ {
			res := requestAuth(t, nil, "GET", srv.URL+"/", "100.0.0.7", "Agent-42/1.0")
			if res.status != 403 || res.rejectReason != "nested-08:nested-16:nested-20:nested-24:r0000:ua0042" {
				t.Fatalf("request %d: unexpected decision %+v", i, res)
			}
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("%d lookups took %v, want bounded lookup under 5s", requests, elapsed)
		}
	})
}

func BenchmarkAuthEndpointLargeOverlappingRuleset(b *testing.B) {
	path := filepath.Join(b.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(largeDecisionConfig()), 0o600); err != nil {
		b.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		b.Fatalf("load config: %v", err)
	}
	handler, err := newHandlerContext(context.Background(), cfg, zerolog.Nop())
	if err != nil {
		b.Fatalf("new handler: %v", err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, err := stdhttp.NewRequest("GET", srv.URL+"/", nil)
		if err != nil {
			b.Fatalf("new request: %v", err)
		}
		req.Header.Set("Nauthd-Real-IP", "100.0.0.7")
		req.Header.Set("Nauthd-User-Agent", "Agent-42/1.0")
		resp, err := srv.Client().Do(req)
		if err != nil {
			b.Fatalf("do request: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 403 || resp.Header.Get("Nauthd-Reject-Reason") != "nested-08:nested-16:nested-20:nested-24:r0000:ua0042" {
			b.Fatalf("unexpected decision: status=%d reason=%q", resp.StatusCode, resp.Header.Get("Nauthd-Reject-Reason"))
		}
	}
}
