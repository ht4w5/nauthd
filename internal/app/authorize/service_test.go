package authorize

import (
	"net/netip"
	"testing"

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

func TestServiceAllowsNilAndEmpty(t *testing.T) {
	var nilService *Service
	if got := nilService.Decide(identity("203.0.113.5", "/x", "agent")); !got.Allowed || got.BandwidthLimit != 0 {
		t.Fatalf("nil Service Decide() = %+v, want allow", got)
	}
	service := New(staticReader{ruleset: acl.NewRuleset(nil, nil, 0)}, nil)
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
	service := New(staticReader{ruleset: ruleset}, program)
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
	service := New(staticReader{ruleset: ruleset}, program)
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
	service := New(staticReader{ruleset: ruleset}, program)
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
	service := New(staticReader{}, program)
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
	service := New(staticReader{ruleset: acl.NewRuleset(nil, nil, 0)}, program)
	got := service.Decide(client.Identity{URI: "/anything", UserAgent: "agent"})
	if !got.Allowed || got.BandwidthLimit != 0 || got.RejectReason != "" {
		t.Fatalf("Decide() = %+v, want invalid-identity allow skipping DSL", got)
	}
}
