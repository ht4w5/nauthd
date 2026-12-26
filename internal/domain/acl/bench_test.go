package acl

import (
	"fmt"
	"net/netip"
	"testing"
)

var benchmarkDecision Decision

func buildLargeRulesetBenchmark() *Ruleset {
	rules := make([]Rule, 0, 1505)
	rules = append(rules,
		NewCIDRRule(netip.MustParsePrefix("100.0.0.0/8"), "nested-08"),
		NewCIDRRule(netip.MustParsePrefix("100.0.0.0/16"), "nested-16"),
		NewCIDRRule(netip.MustParsePrefix("100.0.0.0/20"), "nested-20"),
		NewCIDRRule(netip.MustParsePrefix("100.0.0.0/24"), "nested-24"),
		NewCIDRRule(netip.MustParsePrefix("100.9.9.1/32"), "nested-32-a", "nested-32-b"),
	)
	for i := 0; i < 1000; i++ {
		prefix := netip.MustParsePrefix(fmt.Sprintf("100.%d.%d.0/24", i/256, i%256))
		rules = append(rules, NewCIDRRule(prefix, fmt.Sprintf("r%04d", i)))
	}
	for i := 0; i < 500; i++ {
		rules = append(rules, NewUserAgentRule(fmt.Sprintf("Agent-%d/1.0", i), fmt.Sprintf("ua%04d", i)))
	}
	whitelist := make([]netip.Prefix, 0, 256)
	for i := 0; i < 256; i++ {
		whitelist = append(whitelist, netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", i)))
	}
	return NewRuleset(rules, whitelist, 0)
}

func BenchmarkRulesetEvaluate(b *testing.B) {
	large := buildLargeRulesetBenchmark()
	empty := NewRuleset(nil, nil, 0)

	tests := []struct {
		name      string
		ruleset   *Ruleset
		ip        string
		userAgent string
	}{
		{
			name:      "empty ruleset allow",
			ruleset:   empty,
			ip:        "198.51.100.1",
			userAgent: "Mozilla/5.0",
		},
		{
			name:      "large unmatched allow",
			ruleset:   large,
			ip:        "198.51.100.1",
			userAgent: "UnknownBot/1.0",
		},
		{
			name:      "large whitelist allow",
			ruleset:   large,
			ip:        "10.255.7.1",
			userAgent: "Agent-499/1.0",
		},
		{
			name:      "large CIDR deny only",
			ruleset:   large,
			ip:        "100.3.231.5",
			userAgent: "UnknownBot/1.0",
		},
		{
			name:      "large nested CIDR deny only",
			ruleset:   large,
			ip:        "100.9.9.1",
			userAgent: "UnknownBot/1.0",
		},
		{
			name:      "large User-Agent deny only",
			ruleset:   large,
			ip:        "198.51.100.1",
			userAgent: "Agent-499/1.0",
		},
		{
			name:      "large combined CIDR and User-Agent deny",
			ruleset:   large,
			ip:        "100.3.231.5",
			userAgent: "Agent-499/1.0",
		},
		{
			name:      "large combined nested CIDR and User-Agent deny",
			ruleset:   large,
			ip:        "100.9.9.1",
			userAgent: "Agent-42/1.0",
		},
	}

	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			ip := netip.MustParseAddr(tt.ip)
			ruleset := tt.ruleset
			userAgent := tt.userAgent
			b.ReportAllocs()
			b.ResetTimer()
			var got Decision
			for b.Loop() {
				got = ruleset.Evaluate(ip, userAgent).Decision
			}
			benchmarkDecision = got
		})
	}
}

func BenchmarkRulesetEvaluateParallel(b *testing.B) {
	large := buildLargeRulesetBenchmark()
	ip := netip.MustParseAddr("100.9.9.1")
	userAgent := "Agent-42/1.0"
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = large.Evaluate(ip, userAgent).Decision
		}
	})
}
