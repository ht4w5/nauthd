package acl

import (
	"net/netip"
	"testing"
)

func cidrRule(raw string, reasons ...string) Rule {
	return Rule{Kind: KindCIDR, Prefix: netip.MustParsePrefix(raw), Reasons: reasons}
}

func userAgentRule(userAgent string, reasons ...string) Rule {
	return Rule{Kind: KindUserAgent, UserAgent: userAgent, Reasons: reasons}
}

func matchIP(t *testing.T, ruleset *Ruleset, ip, userAgent string) Decision {
	t.Helper()
	return ruleset.Match(netip.MustParseAddr(ip), userAgent)
}

func TestRulesetAllowsUnmatchedAndInvalidInputs(t *testing.T) {
	empty := NewRuleset(nil, nil, 0)
	if got := matchIP(t, empty, "203.0.113.5", "BadBot/1.0"); got != Allow() {
		t.Fatalf("empty Ruleset Match = %+v, want %+v", got, Allow())
	}

	var nilRuleset *Ruleset
	if got := nilRuleset.Match(netip.MustParseAddr("203.0.113.5"), "BadBot/1.0"); got != Allow() {
		t.Fatalf("nil Ruleset Match = %+v, want %+v", got, Allow())
	}

	uaOnly := NewRuleset([]Rule{userAgentRule("BadBot", "ua-deny")}, nil, 0)
	if got := uaOnly.Match(netip.Addr{}, "BadBot"); got != Allow() {
		t.Fatalf("invalid IP Match = %+v, want %+v", got, Allow())
	}
	if got := matchIP(t, uaOnly, "203.0.113.5", ""); got != Allow() {
		t.Fatalf("empty User-Agent Match = %+v, want %+v", got, Allow())
	}

	ipAndUA := NewRuleset([]Rule{
		cidrRule("203.0.113.0/24", "ip-deny"),
		userAgentRule("BadBot", "ua-deny"),
		userAgentRule("", "empty-ua-target"),
	}, nil, 0)
	if got := matchIP(t, ipAndUA, "203.0.113.5", ""); got != Deny("ip-deny") {
		t.Fatalf("empty User-Agent with matching IP Rule = %+v, want %+v", got, Deny("ip-deny"))
	}
	if got := matchIP(t, ipAndUA, "198.51.100.5", ""); got != Allow() {
		t.Fatalf("empty User-Agent target Rule Match = %+v, want %+v", got, Allow())
	}
}

func TestRulesetMatchesCIDRByAddressFamilyAndMappedIPv6(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("203.0.113.0/24", "ipv4-deny"),
		cidrRule("2001:db8::/32", "ipv6-deny"),
		cidrRule("::ffff:198.51.100.0/120", "mapped-deny"),
	}, nil, 0)
	tests := []struct {
		name string
		ip   string
		want Decision
	}{
		{name: "ipv4 match", ip: "203.0.113.5", want: Deny("ipv4-deny")},
		{name: "ipv4 miss", ip: "203.0.114.5", want: Allow()},
		{name: "ipv4-mapped client matches ipv4 rule", ip: "::ffff:203.0.113.9", want: Deny("ipv4-deny")},
		{name: "ipv6 match", ip: "2001:db8::1", want: Deny("ipv6-deny")},
		{name: "ipv6 miss", ip: "2001:db9::1", want: Allow()},
		{name: "mapped rule matches ipv4 client", ip: "198.51.100.7", want: Deny("mapped-deny")},
		{name: "mapped rule matches ipv4-mapped client", ip: "::ffff:198.51.100.7", want: Deny("mapped-deny")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, "any"); got != tt.want {
				t.Fatalf("Match(%s) = %+v, want %+v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestRulesetMatchesUserAgentExactlyAndCaseSensitively(t *testing.T) {
	ruleset := NewRuleset([]Rule{userAgentRule("BadBot/1.0", "ua-deny")}, nil, 0)
	tests := []struct {
		name      string
		userAgent string
		want      Decision
	}{
		{name: "exact match", userAgent: "BadBot/1.0", want: Deny("ua-deny")},
		{name: "lowercase differs", userAgent: "badbot/1.0", want: Allow()},
		{name: "prefix differs", userAgent: "BadBot", want: Allow()},
		{name: "suffix differs", userAgent: "BadBot/1.0 ", want: Allow()},
		{name: "extra prefix differs", userAgent: "xBadBot/1.0", want: Allow()},
		{name: "empty", userAgent: "", want: Allow()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, "203.0.113.5", tt.userAgent); got != tt.want {
				t.Fatalf("Match(ua=%q) = %+v, want %+v", tt.userAgent, got, tt.want)
			}
		})
	}
}

func TestRulesetMergesOverlappingCIDRReasons(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("203.0.0.0/8", "b"),
		cidrRule("203.0.113.0/24", "c"),
		cidrRule("203.0.113.5/32", "a"),
		cidrRule("203.0.113.5/32", "a"),
		cidrRule("203.0.114.0/24", "z"),
	}, nil, 0)
	tests := []struct {
		name string
		ip   string
		want Decision
	}{
		{name: "nested rules union and deduplicate", ip: "203.0.113.5", want: Deny("a:b:c")},
		{name: "inner subnet without host rule", ip: "203.0.113.6", want: Deny("b:c")},
		{name: "sibling subnet gets only shared and own reasons", ip: "203.0.114.9", want: Deny("b:z")},
		{name: "outer prefix only", ip: "203.1.2.3", want: Deny("b")},
		{name: "outside all rules", ip: "198.51.100.1", want: Allow()},
		{name: "different network", ip: "10.0.0.1", want: Allow()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, ""); got != tt.want {
				t.Fatalf("Match(%s) = %+v, want %+v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestRulesetMergesCIDRAndUserAgentReasons(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("203.0.113.0/24", "cidr-rule", "dup"),
		userAgentRule("BadBot/1.0", "dup", "ua-rule"),
		userAgentRule("BadBot/1.0", "ua-rule"),
	}, nil, 0)
	tests := []struct {
		name      string
		ip        string
		userAgent string
		want      Decision
	}{
		{name: "both match", ip: "203.0.113.5", userAgent: "BadBot/1.0", want: Deny("cidr-rule:dup:ua-rule")},
		{name: "only CIDR matches", ip: "203.0.113.5", userAgent: "Other/1.0", want: Deny("cidr-rule:dup")},
		{name: "only User-Agent matches", ip: "203.0.114.5", userAgent: "BadBot/1.0", want: Deny("dup:ua-rule")},
		{name: "neither matches", ip: "203.0.114.5", userAgent: "Other/1.0", want: Allow()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, tt.userAgent); got != tt.want {
				t.Fatalf("Match(%s, %q) = %+v, want %+v", tt.ip, tt.userAgent, got, tt.want)
			}
		})
	}
}

func TestRulesetRejectReasonByteCapIncludesWholeSortedReasons(t *testing.T) {
	uaRules := []Rule{userAgentRule("Bot", "cc", "aa", "bbbb", "aa")}
	combinedRules := []Rule{
		cidrRule("203.0.113.0/24", "aaa"),
		userAgentRule("Bot", "zzz"),
	}
	tests := []struct {
		name      string
		rules     []Rule
		maxBytes  int
		ip        string
		userAgent string
		want      Decision
	}{
		{name: "all reasons fit exactly", rules: uaRules, maxBytes: 10, ip: "198.51.100.5", userAgent: "Bot", want: Deny("aa:bbbb:cc")},
		{name: "drops reason whose separator overflows", rules: uaRules, maxBytes: 9, ip: "198.51.100.5", userAgent: "Bot", want: Deny("aa:bbbb")},
		{name: "keeps reasons filling cap exactly", rules: uaRules, maxBytes: 7, ip: "198.51.100.5", userAgent: "Bot", want: Deny("aa:bbbb")},
		{name: "drops next reason whole", rules: uaRules, maxBytes: 6, ip: "198.51.100.5", userAgent: "Bot", want: Deny("aa")},
		{name: "first reason fits at cap", rules: uaRules, maxBytes: 2, ip: "198.51.100.5", userAgent: "Bot", want: Deny("aa")},
		{name: "first reason always included whole", rules: uaRules, maxBytes: 1, ip: "198.51.100.5", userAgent: "Bot", want: Deny("aa")},
		{name: "non-positive cap uses default", rules: uaRules, maxBytes: 0, ip: "198.51.100.5", userAgent: "Bot", want: Deny("aa:bbbb:cc")},
		{name: "combined reasons fit", rules: combinedRules, maxBytes: 7, ip: "203.0.113.5", userAgent: "Bot", want: Deny("aaa:zzz")},
		{name: "combined reasons drop trailing", rules: combinedRules, maxBytes: 6, ip: "203.0.113.5", userAgent: "Bot", want: Deny("aaa")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ruleset := NewRuleset(tt.rules, nil, tt.maxBytes)
			if got := matchIP(t, ruleset, tt.ip, tt.userAgent); got != tt.want {
				t.Fatalf("Match(%s, %q) = %+v, want %+v", tt.ip, tt.userAgent, got, tt.want)
			}
		})
	}
}

func TestRulesetWhitelistAllowsBeforeDeny(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("10.0.0.0/8", "deny-v4"),
		cidrRule("2001:db8::/32", "deny-v6"),
		cidrRule("192.0.0.0/16", "deny-doc"),
		userAgentRule("BadBot", "deny-ua"),
	}, []netip.Prefix{
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("2001:db8:abcd::/48"),
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),
	}, 0)
	tests := []struct {
		name      string
		ip        string
		userAgent string
		want      Decision
	}{
		{name: "whitelisted ipv4 overrides CIDR deny", ip: "10.1.2.3", userAgent: "", want: Allow()},
		{name: "whitelisted ipv4 overrides User-Agent deny", ip: "10.1.2.3", userAgent: "BadBot", want: Allow()},
		{name: "ancestor deny still applies outside whitelist", ip: "10.0.1.1", userAgent: "", want: Deny("deny-v4")},
		{name: "sibling denies", ip: "10.2.0.1", userAgent: "", want: Deny("deny-v4")},
		{name: "whitelisted ipv6 overrides CIDR deny", ip: "2001:db8:abcd::1", userAgent: "", want: Allow()},
		{name: "whitelisted ipv6 also overrides User-Agent deny", ip: "2001:db8:abcd:ffff::1", userAgent: "BadBot", want: Allow()},
		{name: "sibling ipv6 denies", ip: "2001:db8:abce::1", userAgent: "", want: Deny("deny-v6")},
		{name: "mapped whitelist allows ipv4 client", ip: "192.0.2.5", userAgent: "", want: Allow()},
		{name: "mapped whitelist allows mapped client", ip: "::ffff:192.0.2.5", userAgent: "", want: Allow()},
		{name: "outside whitelist denies", ip: "192.0.3.5", userAgent: "", want: Deny("deny-doc")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, tt.userAgent); got != tt.want {
				t.Fatalf("Match(%s, %q) = %+v, want %+v", tt.ip, tt.userAgent, got, tt.want)
			}
		})
	}
}

func TestRulesetCountsAreNilSafeAndReflectCanonicalSnapshots(t *testing.T) {
	var nilRuleset *Ruleset
	if got := nilRuleset.RuleCount(); got != 0 {
		t.Fatalf("nil Ruleset RuleCount() = %d, want 0", got)
	}
	if got := nilRuleset.WhitelistCount(); got != 0 {
		t.Fatalf("nil Ruleset WhitelistCount() = %d, want 0", got)
	}

	empty := NewRuleset(nil, nil, 0)
	if empty.RuleCount() != 0 || empty.WhitelistCount() != 0 {
		t.Fatalf("empty Ruleset counts = rules %d whitelist %d, want 0 and 0", empty.RuleCount(), empty.WhitelistCount())
	}

	ruleset := NewRuleset([]Rule{
		cidrRule("203.0.113.7/24", "b"),
		cidrRule("203.0.113.0/24", "a"),
		cidrRule("203.0.113.0/24", "c"),
		userAgentRule("Bot/1.0", "ua"),
		userAgentRule("", "skipped-empty-target"),
	}, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.1.2.3/8"),
		netip.MustParsePrefix("2001:db8::/32"),
	}, 0)
	if got := ruleset.RuleCount(); got != 2 {
		t.Fatalf("RuleCount() = %d, want 2 canonical merged Rules", got)
	}
	if got := ruleset.WhitelistCount(); got != 2 {
		t.Fatalf("WhitelistCount() = %d, want 2 canonical Whitelist entries", got)
	}
}
