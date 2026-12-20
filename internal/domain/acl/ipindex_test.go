package acl

import (
	"net/netip"
	"testing"
)

// The IP trie is exercised through the Ruleset seam so tests stay coupled to
// matching behavior rather than to trie node layout.

func TestPrefixTrieMatchesNestedAndSiblingCIDRs(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("10.0.0.0/8", "outer"),
		cidrRule("10.1.0.0/16", "mid"),
		cidrRule("10.1.2.0/24", "inner"),
		cidrRule("10.2.0.0/16", "sibling"),
		cidrRule("2001:db8::/32", "v6-outer"),
		cidrRule("2001:db8:1::/48", "v6-mid"),
		cidrRule("2001:db8:2::/48", "v6-sibling"),
		cidrRule("2001:db8:1:2::/64", "v6-inner"),
	}, nil, 0)
	tests := []struct {
		name string
		ip   string
		want Decision
	}{
		{name: "ipv4 outer only", ip: "10.3.4.5", want: Deny("outer")},
		{name: "ipv4 ancestor and child", ip: "10.1.9.9", want: Deny("mid:outer")},
		{name: "ipv4 three levels", ip: "10.1.2.3", want: Deny("inner:mid:outer")},
		{name: "ipv4 sibling branch", ip: "10.2.3.4", want: Deny("outer:sibling")},
		{name: "ipv4 outside", ip: "11.0.0.1", want: Allow()},
		{name: "ipv6 outer only", ip: "2001:db8:0:1::1", want: Deny("v6-outer")},
		{name: "ipv6 ancestor and child", ip: "2001:db8:1:ffff::1", want: Deny("v6-mid:v6-outer")},
		{name: "ipv6 three levels", ip: "2001:db8:1:2::1", want: Deny("v6-inner:v6-mid:v6-outer")},
		{name: "ipv6 sibling branch", ip: "2001:db8:2::1", want: Deny("v6-outer:v6-sibling")},
		{name: "ipv6 outside", ip: "2001:db9::1", want: Allow()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, ""); got != tt.want {
				t.Fatalf("Match(%s) = %+v, want %+v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestPrefixTrieRootPrefixAppliesToAllAddresses(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("0.0.0.0/0", "all-v4"),
		cidrRule("::/0", "all-v6"),
		cidrRule("10.0.0.0/8", "ten"),
	}, nil, 0)
	tests := []struct {
		name string
		ip   string
		want Decision
	}{
		{name: "ipv4 root only", ip: "8.8.8.8", want: Deny("all-v4")},
		{name: "ipv4 root and child", ip: "10.1.2.3", want: Deny("all-v4:ten")},
		{name: "ipv6 root only", ip: "2001:db8::1", want: Deny("all-v6")},
		{name: "mapped client uses ipv4 root", ip: "::ffff:8.8.8.8", want: Deny("all-v4")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, ""); got != tt.want {
				t.Fatalf("Match(%s) = %+v, want %+v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestPrefixTrieNormalizesInsertedPrefixesAndClientAddresses(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("203.0.113.200/24", "masked"),
		cidrRule("::ffff:198.51.100.99/120", "mapped"),
	}, nil, 0)
	tests := []struct {
		name string
		ip   string
		want Decision
	}{
		{name: "unnormalized prefix matches masked address", ip: "203.0.113.1", want: Deny("masked")},
		{name: "unnormalized prefix excludes other subnet", ip: "203.0.114.1", want: Allow()},
		{name: "mapped client matches ipv4 prefix", ip: "::ffff:203.0.113.1", want: Deny("masked")},
		{name: "mapped prefix matches ipv4 client", ip: "198.51.100.1", want: Deny("mapped")},
		{name: "mapped prefix excludes other subnet", ip: "198.51.101.1", want: Allow()},
		{name: "mapped prefix matches mapped client", ip: "::ffff:198.51.100.1", want: Deny("mapped")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, ""); got != tt.want {
				t.Fatalf("Match(%s) = %+v, want %+v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestPrefixTrieIgnoresInvalidPrefixesAndZeroValueRules(t *testing.T) {
	t.Run("invalid deny rule and zero-value rules are ignored", func(t *testing.T) {
		ruleset := NewRuleset([]Rule{
			{Kind: KindCIDR, Reasons: []string{"ghost"}},
			{Kind: KindUserAgent, Reasons: []string{"no-ua"}},
			{Reasons: []string{"zero-kind"}},
		}, nil, 0)
		if got := matchIP(t, ruleset, "203.0.113.5", "anything"); got != Allow() {
			t.Fatalf("Match = %+v, want %+v", got, Allow())
		}
	})

	t.Run("invalid whitelist prefix is ignored", func(t *testing.T) {
		ruleset := NewRuleset(
			[]Rule{cidrRule("203.0.113.0/24", "deny")},
			[]netip.Prefix{{}},
			0,
		)
		if got := matchIP(t, ruleset, "203.0.113.5", ""); got != Deny("deny") {
			t.Fatalf("Match = %+v, want %+v", got, Deny("deny"))
		}
	})
}

func TestWhitelistPrefixTrieMatchesEveryPrefixAlongPath(t *testing.T) {
	ruleset := NewRuleset([]Rule{
		cidrRule("10.0.0.0/8", "deny-v4"),
		cidrRule("2001:db8::/32", "deny-v6"),
		cidrRule("192.0.0.0/16", "deny-doc"),
	}, []netip.Prefix{
		netip.MustParsePrefix("10.1.9.9/16"),
		netip.MustParsePrefix("2001:db8:abcd::/48"),
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),
	}, 0)
	tests := []struct {
		name string
		ip   string
		want Decision
	}{
		{name: "normalized ipv4 whitelist allows", ip: "10.1.2.3", want: Allow()},
		{name: "ipv4 outside whitelist denies", ip: "10.0.1.1", want: Deny("deny-v4")},
		{name: "ipv4 sibling denies", ip: "10.2.0.1", want: Deny("deny-v4")},
		{name: "ipv6 whitelist exact prefix", ip: "2001:db8:abcd::1", want: Allow()},
		{name: "ipv6 whitelist descendant", ip: "2001:db8:abcd:ffff::1", want: Allow()},
		{name: "ipv6 sibling denies", ip: "2001:db8:abce::1", want: Deny("deny-v6")},
		{name: "mapped whitelist allows ipv4 client", ip: "192.0.2.5", want: Allow()},
		{name: "mapped whitelist allows mapped client", ip: "::ffff:192.0.2.5", want: Allow()},
		{name: "outside mapped whitelist denies", ip: "192.0.3.5", want: Deny("deny-doc")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchIP(t, ruleset, tt.ip, ""); got != tt.want {
				t.Fatalf("Match(%s) = %+v, want %+v", tt.ip, got, tt.want)
			}
		})
	}
}
