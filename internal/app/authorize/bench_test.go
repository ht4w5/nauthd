package authorize

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	appstore "github.com/ht4w5/nauthd/internal/app/store"
	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
	"github.com/ht4w5/nauthd/internal/infra/metrics"
)

var benchmarkAuthorizeDecision acl.Decision

func benchmarkRuleset() *acl.Ruleset {
	rules := make([]acl.Rule, 0, 1504)
	rules = append(rules,
		acl.NewCIDRRule(netip.MustParsePrefix("100.0.0.0/8"), "nested-08"),
		acl.NewCIDRRule(netip.MustParsePrefix("100.0.0.0/16"), "nested-16"),
		acl.NewCIDRRule(netip.MustParsePrefix("100.0.0.0/20"), "nested-20"),
		acl.NewCIDRRule(netip.MustParsePrefix("100.0.0.0/24"), "nested-24"),
	)
	for i := 0; i < 1000; i++ {
		prefix := netip.MustParsePrefix(fmt.Sprintf("100.%d.%d.0/24", i/256, i%256))
		rules = append(rules, acl.NewCIDRRule(prefix, fmt.Sprintf("r%04d", i)))
	}
	for i := 0; i < 500; i++ {
		rules = append(rules, acl.NewUserAgentRule(fmt.Sprintf("Agent-%d/1.0", i), fmt.Sprintf("ua%04d", i)))
	}
	whitelist := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	return acl.NewRuleset(rules, whitelist, 0)
}

func benchmarkPolicy(b *testing.B) *policy.Compiled {
	b.Helper()
	bandwidth := int64(102400)
	program, err := policy.Compile([]policy.Rule{
		{
			Name:   "deny-admin",
			Filter: `uri prefix "/admin/" and not agent keyword "trusted"`,
			Deny:   &policy.DenyAction{Reason: "dsl-admin-denied"},
		},
		{
			Name:   "complex-deny",
			Filter: `(src 203.0.113.0/24 and uri prefix "/restricted/") or (uri prefix "/restricted/" and agent regex "^BadBot/[0-9]+$")`,
			Deny:   &policy.DenyAction{Reason: "dsl-restricted-denied"},
		},
		{
			Name:   "throttle-media",
			Filter: `uri prefix "/media/" and not src 10.0.0.0/8`,
			Allow:  &policy.AllowAction{Bandwidth: &bandwidth},
		},
		{
			Name:   "route-legacy",
			Filter: `uri prefix "/legacy/"`,
			Goto:   &policy.GotoAction{Rule: "legacy-deny"},
		},
		{
			Name:   "legacy-deny",
			Filter: `uri prefix "/legacy/" and agent keyword "bad-legacy"`,
			Deny:   &policy.DenyAction{Reason: "dsl-legacy-denied"},
		},
	}, "", nil)
	if err != nil {
		b.Fatalf("policy.Compile() error = %v", err)
	}
	return program
}

type benchmarkNoopPolicyObserver struct{}

func (benchmarkNoopPolicyObserver) ObservePolicyRuleMatch(policy.PolicyRuleMatch) {}
func (benchmarkNoopPolicyObserver) ObservePolicyEvaluation(policy.Evaluation, time.Duration) {
}

func BenchmarkServiceDecide(b *testing.B) {
	ruleset := appstore.New(benchmarkRuleset())
	program := benchmarkPolicy(b)

	tests := []struct {
		name     string
		reader   RulesetReader
		program  *policy.Compiled
		observer PolicyObserver
		identity func() (ip netip.Addr, uri, ua string)
	}{
		{
			name:    "nil service baseline",
			reader:  nil,
			program: nil,
			identity: func() (netip.Addr, string, string) {
				return netip.MustParseAddr("198.51.100.1"), "/app", "Mozilla/5.0"
			},
		},
		{
			name:    "large ruleset unmatched no policy",
			reader:  ruleset,
			program: nil,
			identity: func() (netip.Addr, string, string) {
				return netip.MustParseAddr("198.51.100.1"), "/app", "Mozilla/5.0"
			},
		},
		{
			name:    "large ruleset whitelist skips policy",
			reader:  ruleset,
			program: program,
			identity: func() (netip.Addr, string, string) {
				return netip.MustParseAddr("10.1.2.3"), "/admin/users", "BadBot/42"
			},
		},
		{
			name:    "large ruleset combined deny skips policy",
			reader:  ruleset,
			program: program,
			identity: func() (netip.Addr, string, string) {
				return netip.MustParseAddr("100.3.231.5"), "/media/video", "Agent-42/1.0"
			},
		},
		{
			name:    "policy deny",
			reader:  ruleset,
			program: program,
			identity: func() (netip.Addr, string, string) {
				return netip.MustParseAddr("198.51.100.1"), "/admin/users", "Mozilla/5.0"
			},
		},
		{
			name:    "policy allow with bandwidth",
			reader:  ruleset,
			program: program,
			identity: func() (netip.Addr, string, string) {
				return netip.MustParseAddr("198.51.100.1"), "/media/video", "Mozilla/5.0"
			},
		},
		{
			name:     "policy allow with bandwidth and noop observer",
			reader:   ruleset,
			program:  program,
			observer: benchmarkNoopPolicyObserver{},
			identity: func() (netip.Addr, string, string) {
				return netip.MustParseAddr("198.51.100.1"), "/media/video", "Mozilla/5.0"
			},
		},
	}

	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			ip, uri, ua := tt.identity()
			requestIdentity := identityWith(ip, uri, ua)
			service := New(tt.reader, tt.program, tt.observer)
			b.ReportAllocs()
			b.ResetTimer()
			var got acl.Decision
			for b.Loop() {
				got = service.Decide(requestIdentity)
			}
			benchmarkAuthorizeDecision = got
		})
	}
}

func identityWith(ip netip.Addr, uri, ua string) client.Identity {
	return client.Identity{IP: ip, URI: uri, UserAgent: ua}
}

func BenchmarkServiceDecideWithPolicyMetrics(b *testing.B) {
	ruleset := appstore.New(benchmarkRuleset())
	program := benchmarkPolicy(b)
	observer := metrics.NewRegistry().NewPolicyMetrics(program)
	service := New(ruleset, program, observer)
	requestIdentity := identityWith(netip.MustParseAddr("198.51.100.1"), "/media/video", "Mozilla/5.0")

	b.ReportAllocs()
	b.ResetTimer()
	var got acl.Decision
	for b.Loop() {
		got = service.Decide(requestIdentity)
	}
	benchmarkAuthorizeDecision = got
}
