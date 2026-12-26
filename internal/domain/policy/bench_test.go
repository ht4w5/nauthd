package policy_test

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

var benchmarkDecision acl.Decision

func benchmarkIdentity(ip, uri, agent string) client.Identity {
	return client.Identity{
		IP:        netip.MustParseAddr(ip),
		URI:       uri,
		UserAgent: agent,
	}
}

func benchmarkCompile(b *testing.B, rules []policy.Rule) *policy.Compiled {
	b.Helper()
	program, err := policy.Compile(rules, "", nil)
	if err != nil {
		b.Fatalf("Compile() error = %v", err)
	}
	return program
}

func manyMissRules(n int) []policy.Rule {
	rules := make([]policy.Rule, 0, n)
	for i := 0; i < n; i++ {
		rules = append(rules, policy.Rule{
			Name:   fmt.Sprintf("miss-%02d", i),
			Filter: fmt.Sprintf(`uri prefix "/path%02d/"`, i),
			Deny:   &policy.DenyAction{Reason: fmt.Sprintf("miss-%02d", i)},
		})
	}
	return rules
}

func gotoChainRules() []policy.Rule {
	return []policy.Rule{
		{Name: "goto-0", Filter: `uri prefix "/go"`, Goto: &policy.GotoAction{Rule: "goto-2"}},
		{Name: "skip-1", Filter: `uri prefix "/never"`, Deny: &policy.DenyAction{Reason: "skip-1"}},
		{Name: "goto-2", Filter: `uri prefix "/go"`, Goto: &policy.GotoAction{Rule: "goto-4"}},
		{Name: "skip-3", Filter: `uri prefix "/never"`, Deny: &policy.DenyAction{Reason: "skip-3"}},
		{Name: "goto-4", Filter: `uri prefix "/go"`, Goto: &policy.GotoAction{Rule: "goto-6"}},
		{Name: "skip-5", Filter: `uri prefix "/never"`, Deny: &policy.DenyAction{Reason: "skip-5"}},
		{Name: "goto-6", Filter: `uri prefix "/go"`, Deny: &policy.DenyAction{Reason: "chain-end"}},
	}
}

func boolChainFilter(n int) string {
	filter := `uri prefix "/chain"`
	for i := 0; i < n; i++ {
		filter = "(agent keyword \"bot\" and " + filter + ")"
	}
	return filter
}

func BenchmarkCompiledEvaluate(b *testing.B) {
	bandwidth := int64(102400)
	complexFilter := `(src 203.0.113.0/24 and uri prefix "/admin/" and not agent keyword "trusted") or (uri prefix "/media/" and agent regex '^Mozilla/[0-9]+\.[0-9]+$')`

	tests := []struct {
		name     string
		rules    []policy.Rule
		identity client.Identity
	}{
		{
			name:     "nil policy default allow",
			identity: benchmarkIdentity("198.51.100.1", "/app", "Mozilla/5.0"),
		},
		{
			name:     "empty policy default allow",
			rules:    []policy.Rule{},
			identity: benchmarkIdentity("198.51.100.1", "/app", "Mozilla/5.0"),
		},
		{
			name: "simple URI prefix allow first rule",
			rules: []policy.Rule{{
				Name:   "media",
				Filter: `uri prefix "/media/"`,
				Allow:  &policy.AllowAction{Bandwidth: &bandwidth},
			}},
			identity: benchmarkIdentity("198.51.100.1", "/media/video/1", "Mozilla/5.0"),
		},
		{
			name:     "miss through 32 URI prefix rules",
			rules:    manyMissRules(32),
			identity: benchmarkIdentity("198.51.100.1", "/not-matched", "Mozilla/5.0"),
		},
		{
			name: "complex filter match",
			rules: []policy.Rule{{
				Name:   "complex",
				Filter: complexFilter,
				Allow:  &policy.AllowAction{Bandwidth: &bandwidth},
			}},
			identity: benchmarkIdentity("198.51.100.1", "/media/video", "Mozilla/5.0"),
		},
		{
			name: "complex filter miss",
			rules: []policy.Rule{{
				Name:   "complex",
				Filter: complexFilter,
				Allow:  &policy.AllowAction{Bandwidth: &bandwidth},
			}},
			identity: benchmarkIdentity("198.51.100.1", "/other", "Mozilla/5.0"),
		},
		{
			name: "agent regex match",
			rules: []policy.Rule{{
				Name:   "bad-bot",
				Filter: `agent regex "^BadBot/[0-9]+$"`,
				Deny:   &policy.DenyAction{Reason: "bad-bot"},
			}},
			identity: benchmarkIdentity("198.51.100.1", "/app", "BadBot/42"),
		},
		{
			name: "agent regex miss",
			rules: []policy.Rule{{
				Name:   "bad-bot",
				Filter: `agent regex "^BadBot/[0-9]+$"`,
				Deny:   &policy.DenyAction{Reason: "bad-bot"},
			}},
			identity: benchmarkIdentity("198.51.100.1", "/app", "Mozilla/5.0"),
		},
		{
			name:     "goto chain four filters",
			rules:    gotoChainRules(),
			identity: benchmarkIdentity("198.51.100.1", "/go/page", "Mozilla/5.0"),
		},
		{
			name: "nested boolean chain 16 deep",
			rules: []policy.Rule{{
				Name:   "deep",
				Filter: boolChainFilter(16),
				Deny:   &policy.DenyAction{Reason: "deep-match"},
			}},
			identity: benchmarkIdentity("198.51.100.1", "/chain/x", "some-bot-agent"),
		},
	}

	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			program := benchmarkCompile(b, tt.rules)
			identity := tt.identity
			b.ReportAllocs()
			b.ResetTimer()
			var got acl.Decision
			for b.Loop() {
				got = program.Evaluate(identity)
			}
			benchmarkDecision = got
		})
	}
}

type benchmarkPolicySink struct {
	matches int
}

func (s *benchmarkPolicySink) ObservePolicyRuleMatch(policy.PolicyRuleMatch) { s.matches++ }

func BenchmarkCompiledEvaluateObserved(b *testing.B) {
	program := benchmarkCompile(b, []policy.Rule{
		{
			Name:   "miss",
			Filter: `uri prefix "/never/"`,
			Deny:   &policy.DenyAction{Reason: "miss"},
		},
		{
			Name:   "deny",
			Filter: `uri prefix "/admin/" and agent keyword "bot"`,
			Deny:   &policy.DenyAction{Reason: "denied"},
		},
	})
	identity := benchmarkIdentity("198.51.100.1", "/admin/users", "bad-bot")

	b.Run("nil sink", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		var got acl.Decision
		for b.Loop() {
			got = program.EvaluateObserved(identity, nil).Decision
		}
		benchmarkDecision = got
	})

	b.Run("counting sink", func(b *testing.B) {
		sink := &benchmarkPolicySink{}
		var got acl.Decision
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			got = program.EvaluateObserved(identity, sink).Decision
		}
		benchmarkDecision = got
	})
}
