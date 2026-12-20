package acl

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestRulesetExposesCanonicalMergedRulesAndWhitelist(t *testing.T) {
	rules := []Rule{
		userAgentRule("zebra/1.0", "ua-z"),
		cidrRule("2001:db8:1::/48", "v6-b"),
		cidrRule("203.0.113.5/32", "b", "a"),
		cidrRule("203.0.113.0/24", "c"),
		cidrRule("203.0.113.5/32", "a", "c"),
		cidrRule("203.0.113.200/24", "d"),
		cidrRule("::ffff:198.51.100.99/120", "mapped"),
		cidrRule("198.51.100.0/24", "mapped2"),
		cidrRule("2001:db8::/32", "v6-a"),
		userAgentRule("SharedBot/1.0", "z", "a", "z"),
		userAgentRule("SharedBot/1.0", "m"),
		userAgentRule("AnotherBot/1.0", "alpha"),
		{Kind: KindCIDR, Prefix: netip.Prefix{}, Reasons: []string{"invalid-prefix"}},
		userAgentRule("", "empty-ua"),
		{Reasons: []string{"zero-kind"}},
		cidrRule("203.0.114.0/24", "", "ok", ""),
	}
	whitelist := []netip.Prefix{
		netip.MustParsePrefix("2001:db8::1/64"),
		netip.MustParsePrefix("10.1.2.3/8"),
		netip.MustParsePrefix("::ffff:192.0.2.99/120"),
		netip.MustParsePrefix("10.0.0.5/8"),
		{},
	}

	ruleset := NewRuleset(rules, whitelist, 512)

	wantRules := []Rule{
		{Kind: KindCIDR, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Reasons: []string{"mapped", "mapped2"}},
		{Kind: KindCIDR, Prefix: netip.MustParsePrefix("203.0.113.0/24"), Reasons: []string{"c", "d"}},
		{Kind: KindCIDR, Prefix: netip.MustParsePrefix("203.0.113.5/32"), Reasons: []string{"a", "b", "c"}},
		{Kind: KindCIDR, Prefix: netip.MustParsePrefix("203.0.114.0/24"), Reasons: []string{"ok"}},
		{Kind: KindCIDR, Prefix: netip.MustParsePrefix("2001:db8::/32"), Reasons: []string{"v6-a"}},
		{Kind: KindCIDR, Prefix: netip.MustParsePrefix("2001:db8:1::/48"), Reasons: []string{"v6-b"}},
		{Kind: KindUserAgent, UserAgent: "AnotherBot/1.0", Reasons: []string{"alpha"}},
		{Kind: KindUserAgent, UserAgent: "SharedBot/1.0", Reasons: []string{"a", "m", "z"}},
		{Kind: KindUserAgent, UserAgent: "zebra/1.0", Reasons: []string{"ua-z"}},
	}
	if got := ruleset.Rules(); !reflect.DeepEqual(got, wantRules) {
		t.Fatalf("Rules() = %#v, want %#v", got, wantRules)
	}

	wantWhitelist := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8::/64"),
	}
	if got := ruleset.Whitelist(); !reflect.DeepEqual(got, wantWhitelist) {
		t.Fatalf("Whitelist() = %#v, want %#v", got, wantWhitelist)
	}
	if got := ruleset.MaxRejectReasonBytes(); got != 512 {
		t.Fatalf("MaxRejectReasonBytes() = %d, want 512", got)
	}
	if got := NewRuleset(nil, nil, 0).MaxRejectReasonBytes(); got != DefaultMaxRejectReasonBytes {
		t.Fatalf("MaxRejectReasonBytes() default = %d, want %d", got, DefaultMaxRejectReasonBytes)
	}
}

func TestRulesetCanonicalAccessorsDoNotExposeMutableState(t *testing.T) {
	inputReasons := []string{"z", "a"}
	ruleset := NewRuleset(
		[]Rule{cidrRule("203.0.113.0/24", inputReasons...)},
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		1024,
	)
	// Mutating the construction input after NewRuleset must not change the snapshot.
	inputReasons[0] = "mutated-input"

	gotRules := ruleset.Rules()
	gotRules[0].Prefix = netip.MustParsePrefix("198.51.100.0/24")
	gotRules[0].Reasons[0] = "mutated-reasons"
	gotWhitelist := ruleset.Whitelist()
	gotWhitelist[0] = netip.MustParsePrefix("192.0.2.0/24")

	wantRules := []Rule{
		{Kind: KindCIDR, Prefix: netip.MustParsePrefix("203.0.113.0/24"), Reasons: []string{"a", "z"}},
	}
	if got := ruleset.Rules(); !reflect.DeepEqual(got, wantRules) {
		t.Fatalf("Rules() after caller mutation = %#v, want %#v", got, wantRules)
	}
	wantWhitelist := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if got := ruleset.Whitelist(); !reflect.DeepEqual(got, wantWhitelist) {
		t.Fatalf("Whitelist() after caller mutation = %#v, want %#v", got, wantWhitelist)
	}
}

func TestEmptyRulesetCanonicalAccessorsReturnEmptyLists(t *testing.T) {
	ruleset := NewRuleset(nil, nil, 0)
	if got := ruleset.Rules(); len(got) != 0 || got == nil {
		t.Fatalf("Rules() = %#v, want non-nil empty slice", got)
	}
	if got := ruleset.Whitelist(); len(got) != 0 || got == nil {
		t.Fatalf("Whitelist() = %#v, want non-nil empty slice", got)
	}
}
