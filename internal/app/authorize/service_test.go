package authorize

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

type staticReader struct {
	ruleset *acl.Ruleset
}

func (r staticReader) Load() *acl.Ruleset { return r.ruleset }

func compilePolicy(t *testing.T, rules []policy.Rule) *policy.Compiled {
	t.Helper()
	program, err := policy.Compile(rules, "", nil)
	if err != nil {
		t.Fatalf("policy.Compile() error = %v", err)
	}
	return program
}

func identity(ip, uri, userAgent string) client.Identity {
	return client.Identity{
		IP:        netip.MustParseAddr(ip),
		URI:       uri,
		UserAgent: userAgent,
	}
}

func int64Ptr(v int64) *int64 { return &v }

type policyObserver struct {
	matches     []policy.PolicyRuleMatch
	evaluations []policy.Evaluation
	durations   []time.Duration
}

func (o *policyObserver) ObservePolicyRuleMatch(match policy.PolicyRuleMatch) {
	o.matches = append(o.matches, match)
}

func (o *policyObserver) ObservePolicyEvaluation(evaluation policy.Evaluation, duration time.Duration) {
	o.evaluations = append(o.evaluations, evaluation)
	o.durations = append(o.durations, duration)
}

func TestServiceAllowsNilAndEmpty(t *testing.T) {
	var nilService *Service
	if got := nilService.Decide(identity("203.0.113.5", "/x", "agent")); !got.Allowed || got.BandwidthLimit != 0 {
		t.Fatalf("nil Service Decide() = %+v, want allow", got)
	}
	service := New(staticReader{ruleset: acl.NewRuleset(nil, nil, 0)}, nil, nil)
	if got := service.Decide(identity("203.0.113.5", "/x", "agent")); !got.Allowed || got.BandwidthLimit != 0 {
		t.Fatalf("no-policy Decide() = %+v, want allow", got)
	}
}

func TestServiceDenyRulesWinOverDSL(t *testing.T) {
	ruleset := acl.NewRuleset([]acl.Rule{
		acl.NewCIDRRule(netip.MustParsePrefix("203.0.113.0/24"), "cidr-deny"),
	}, nil, 0)
	program := compilePolicy(t, []policy.Rule{{
		Name:   "allow-bandwidth",
		Filter: `uri prefix "/"`,
		Allow:  &policy.AllowAction{Bandwidth: int64Ptr(999)},
	}})
	service := New(staticReader{ruleset: ruleset}, program, nil)
	got := service.Decide(identity("203.0.113.5", "/media/x", "agent"))
	if got.Allowed || got.RejectReason != "cidr-deny" || got.BandwidthLimit != 0 {
		t.Fatalf("Decide() = %+v, want deny cidr-deny without bandwidth", got)
	}
}

func TestServiceWhitelistSkipsDSL(t *testing.T) {
	ruleset := acl.NewRuleset(nil, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
	}, 0)
	program := compilePolicy(t, []policy.Rule{{
		Name:   "deny-all",
		Filter: `uri prefix "/"`,
		Deny:   &policy.DenyAction{Reason: "dsl-deny"},
	}})
	service := New(staticReader{ruleset: ruleset}, program, nil)
	got := service.Decide(identity("10.1.2.3", "/anything", "agent"))
	if !got.Allowed || got.BandwidthLimit != 0 || got.RejectReason != "" {
		t.Fatalf("Decide() = %+v, want whitelisted allow skipping DSL", got)
	}
}

func TestServiceRunsDSLOnlyOnNoMatch(t *testing.T) {
	ruleset := acl.NewRuleset(nil, nil, 0)
	program := compilePolicy(t, []policy.Rule{
		{
			Name:   "deny-admin",
			Filter: `uri prefix "/admin"`,
			Deny:   &policy.DenyAction{Reason: "dsl-blocked"},
		},
		{
			Name:   "throttle-media",
			Filter: `uri prefix "/media/"`,
			Allow:  &policy.AllowAction{Bandwidth: int64Ptr(102400)},
		},
	})
	service := New(staticReader{ruleset: ruleset}, program, nil)
	tests := []struct {
		name       string
		uri        string
		wantAllow  bool
		wantBW     int64
		wantReason string
	}{
		{name: "dsl deny", uri: "/admin/users", wantAllow: false, wantReason: "dsl-blocked"},
		{name: "dsl allow with bandwidth", uri: "/media/video", wantAllow: true, wantBW: 102400},
		{name: "default allow after no match", uri: "/other", wantAllow: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := service.Decide(identity("198.51.100.1", tt.uri, "agent"))
			if got.Allowed != tt.wantAllow || got.BandwidthLimit != tt.wantBW || got.RejectReason != tt.wantReason {
				t.Fatalf("Decide() = %+v, want allowed=%v bandwidth=%d reason=%q",
					got, tt.wantAllow, tt.wantBW, tt.wantReason)
			}
		})
	}
}

func TestServicePassesRequestFieldsToDSL(t *testing.T) {
	program := compilePolicy(t, []policy.Rule{
		{
			Name:   "ip-uri-agent",
			Filter: `src 203.0.113.0/24 and uri prefix "/x" and agent keyword "bot"`,
			Deny:   &policy.DenyAction{Reason: "all-three-match"},
		},
	})
	service := New(staticReader{}, program, nil)
	got := service.Decide(identity("203.0.113.9", "/x/y", "some-bot"))
	if got.Allowed || got.RejectReason != "all-three-match" {
		t.Fatalf("Decide() = %+v, want deny all-three-match", got)
	}
	got = service.Decide(identity("203.0.113.9", "/x/y", "human"))
	if !got.Allowed {
		t.Fatalf("Decide() = %+v, want allow", got)
	}
}

func TestServiceInvalidIPAllowsBeforeDSL(t *testing.T) {
	program := compilePolicy(t, []policy.Rule{{
		Name:   "deny-uri",
		Filter: `uri prefix "/"`,
		Deny:   &policy.DenyAction{Reason: "dsl-deny"},
	}})
	service := New(staticReader{ruleset: acl.NewRuleset(nil, nil, 0)}, program, nil)
	got := service.Decide(client.Identity{URI: "/anything", UserAgent: "agent"})
	if !got.Allowed || got.BandwidthLimit != 0 || got.RejectReason != "" {
		t.Fatalf("Decide() = %+v, want invalid-identity allow skipping DSL", got)
	}
}

func TestServiceDoesNotObserveSkippedPolicyEvaluations(t *testing.T) {
	denyAll := compilePolicy(t, []policy.Rule{{
		Name:   "deny-all",
		Filter: `uri prefix "/"`,
		Deny:   &policy.DenyAction{Reason: "dsl-deny"},
	}})
	tests := []struct {
		name     string
		reader   RulesetReader
		program  *policy.Compiled
		identity client.Identity
	}{
		{
			name:     "invalid identity",
			reader:   staticReader{ruleset: acl.NewRuleset(nil, nil, 0)},
			program:  denyAll,
			identity: client.Identity{URI: "/anything", UserAgent: "agent"},
		},
		{
			name: "whitelist",
			reader: staticReader{
				ruleset: acl.NewRuleset(nil, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, 0),
			},
			program:  denyAll,
			identity: identity("10.1.2.3", "/anything", "agent"),
		},
		{
			name: "deny rule",
			reader: staticReader{
				ruleset: acl.NewRuleset([]acl.Rule{
					acl.NewCIDRRule(netip.MustParsePrefix("203.0.113.0/24"), "cidr-deny"),
				}, nil, 0),
			},
			program:  denyAll,
			identity: identity("203.0.113.5", "/anything", "agent"),
		},
		{
			name:     "nil policy",
			reader:   staticReader{ruleset: acl.NewRuleset(nil, nil, 0)},
			program:  nil,
			identity: identity("198.51.100.1", "/anything", "agent"),
		},
		{
			name:     "empty policy",
			reader:   staticReader{ruleset: acl.NewRuleset(nil, nil, 0)},
			program:  compilePolicy(t, nil),
			identity: identity("198.51.100.1", "/anything", "agent"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			observer := &policyObserver{}
			service := New(tt.reader, tt.program, observer)
			_ = service.Decide(tt.identity)
			if len(observer.matches) != 0 || len(observer.evaluations) != 0 || len(observer.durations) != 0 {
				t.Fatalf("skipped Policy evaluation notified observer: matches=%+v evaluations=%+v durations=%+v",
					observer.matches, observer.evaluations, observer.durations)
			}
		})
	}
}

func TestServiceObservesActualPolicyEvaluations(t *testing.T) {
	program := compilePolicy(t, []policy.Rule{
		{
			Name:   "deny-admin",
			Filter: `uri prefix "/admin"`,
			Deny:   &policy.DenyAction{Reason: "dsl-admin-denied"},
		},
		{
			Name:   "throttle-media",
			Filter: `uri prefix "/media/"`,
			Allow:  &policy.AllowAction{Bandwidth: int64Ptr(102400)},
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
	})
	observer := &policyObserver{}
	service := New(staticReader{ruleset: acl.NewRuleset(nil, nil, 0)}, program, observer)

	tests := []struct {
		name        string
		uri         string
		ua          string
		wantAllowed bool
		wantBW      int64
		wantReason  string
		wantOutcome policy.Outcome
		wantMatches []policy.PolicyRuleMatch
	}{
		{
			name:        "deny action",
			uri:         "/admin/users",
			ua:          "Mozilla",
			wantOutcome: policy.OutcomeDeny,
			wantReason:  "dsl-admin-denied",
			wantMatches: []policy.PolicyRuleMatch{{Name: "deny-admin", Action: policy.ActionDeny}},
		},
		{
			name:        "allow action with bandwidth",
			uri:         "/media/video",
			ua:          "Mozilla",
			wantAllowed: true,
			wantBW:      102400,
			wantOutcome: policy.OutcomeAllow,
			wantMatches: []policy.PolicyRuleMatch{{Name: "throttle-media", Action: policy.ActionAllow}},
		},
		{
			name:        "default allow",
			uri:         "/nothing",
			ua:          "Mozilla",
			wantAllowed: true,
			wantOutcome: policy.OutcomeDefaultAllow,
		},
		{
			name:        "goto target filter false falls through",
			uri:         "/legacy/page",
			ua:          "normal",
			wantAllowed: true,
			wantOutcome: policy.OutcomeDefaultAllow,
			wantMatches: []policy.PolicyRuleMatch{{Name: "route-legacy", Action: policy.ActionGoto}},
		},
		{
			name:        "goto target filter true denies",
			uri:         "/legacy/page",
			ua:          "bad-legacy",
			wantOutcome: policy.OutcomeDeny,
			wantReason:  "dsl-legacy-denied",
			wantMatches: []policy.PolicyRuleMatch{
				{Name: "route-legacy", Action: policy.ActionGoto},
				{Name: "legacy-deny", Action: policy.ActionDeny},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			observer.matches = nil
			observer.evaluations = nil
			observer.durations = nil

			got := service.Decide(identity("198.51.100.1", tt.uri, tt.ua))
			if got.Allowed != tt.wantAllowed || got.BandwidthLimit != tt.wantBW || got.RejectReason != tt.wantReason {
				t.Fatalf("Decide() = %+v, want allowed=%v bandwidth=%d reason=%q",
					got, tt.wantAllowed, tt.wantBW, tt.wantReason)
			}
			if len(observer.evaluations) != 1 {
				t.Fatalf("ObservePolicyEvaluation calls = %d, want 1", len(observer.evaluations))
			}
			observed := observer.evaluations[0]
			if observed.Decision != got || observed.Outcome != tt.wantOutcome {
				t.Fatalf("observed Evaluation = %+v, want Decision %+v Outcome %q", observed, got, tt.wantOutcome)
			}
			if len(observer.durations) != 1 || observer.durations[0] < 0 {
				t.Fatalf("observed durations = %v, want one non-negative duration", observer.durations)
			}
			if !reflect.DeepEqual(observer.matches, tt.wantMatches) {
				t.Fatalf("observed matches = %+v, want %+v", observer.matches, tt.wantMatches)
			}
		})
	}
}
