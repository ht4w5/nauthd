package acl

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParsePrefixNormalizesAndTrims(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "masks host bits", raw: "203.0.113.5/24", want: "203.0.113.0/24"},
		{name: "trims whitespace", raw: " 203.0.113.0/24\n", want: "203.0.113.0/24"},
		{name: "unmaps ipv4-mapped ipv6", raw: "::ffff:203.0.113.5/120", want: "203.0.113.0/24"},
		{name: "masks ipv6 host bits", raw: "2001:db8::1/64", want: "2001:db8::/64"},
		{name: "canonicalizes ipv6", raw: "2001:0db8:0000:0000:0000:0000:0000:0001/128", want: "2001:db8::1/128"},
		{name: "empty", raw: "", wantErr: true},
		{name: "garbage", raw: "not-a-cidr", wantErr: true},
		{name: "bare address", raw: "203.0.113.5", wantErr: true},
		{name: "ipv4 prefix too long", raw: "203.0.113.0/33", wantErr: true},
		{name: "ipv6 prefix too long", raw: "2001:db8::/129", wantErr: true},
		{name: "zone not allowed", raw: "fe80::1%eth0/64", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParsePrefix(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParsePrefix(%q) = %v, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePrefix(%q) error = %v", tt.raw, err)
			}
			if got.String() != tt.want {
				t.Fatalf("ParsePrefix(%q) = %q, want %q", tt.raw, got.String(), tt.want)
			}
		})
	}
}

func TestParseTargetAcceptsIPsAndCIDRs(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "ipv4 address", raw: "203.0.113.5", want: "203.0.113.5/32"},
		{name: "ipv6 address with whitespace", raw: " 2001:db8::1 ", want: "2001:db8::1/128"},
		{name: "ipv4-mapped ipv6 address", raw: "::ffff:203.0.113.5", want: "203.0.113.5/32"},
		{name: "ipv4 cidr", raw: "203.0.113.5/24", want: "203.0.113.0/24"},
		{name: "ipv4-mapped ipv6 cidr", raw: "::ffff:203.0.113.5/120", want: "203.0.113.0/24"},
		{name: "ipv6 cidr", raw: "2001:db8::1/48", want: "2001:db8::/48"},
		{name: "empty", raw: "", wantErr: true},
		{name: "address with port", raw: "203.0.113.5:80", wantErr: true},
		{name: "bracketed address", raw: "[203.0.113.5]", wantErr: true},
		{name: "comma list", raw: "203.0.113.5,198.51.100.1", wantErr: true},
		{name: "ipv6 zone", raw: "fe80::1%eth0", wantErr: true},
		{name: "ipv6 zone in prefix", raw: "fe80::1%eth0/64", wantErr: true},
		{name: "garbage", raw: "not-an-ip", wantErr: true},
		{name: "invalid cidr bits", raw: "203.0.113.0/33", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTarget(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseTarget(%q) = %v, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTarget(%q) error = %v", tt.raw, err)
			}
			if got.String() != tt.want {
				t.Fatalf("ParseTarget(%q) = %q, want %q", tt.raw, got.String(), tt.want)
			}
		})
	}
}

func TestNormalizePrefixMasksAndUnmaps(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "masks ipv4 host bits", in: "203.0.113.200/24", want: "203.0.113.0/24"},
		{name: "keeps ipv4 host prefix", in: "203.0.113.5/32", want: "203.0.113.5/32"},
		{name: "unmaps ipv4-mapped ipv6", in: "::ffff:203.0.113.200/120", want: "203.0.113.0/24"},
		{name: "masks ipv6 host bits", in: "2001:db8::1234/48", want: "2001:db8::/48"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizePrefix(netip.MustParsePrefix(tt.in))
			if got.String() != tt.want {
				t.Fatalf("NormalizePrefix(%q) = %q, want %q", tt.in, got.String(), tt.want)
			}
		})
	}

	if got := NormalizePrefix(netip.Prefix{}); got.IsValid() {
		t.Fatalf("NormalizePrefix(invalid) = %v, want invalid prefix", got)
	}
}

func TestRuleConstructorsPreserveTargetKindAndReasons(t *testing.T) {
	cidr := NewCIDRRule(netip.MustParsePrefix("203.0.113.7/24"), "r1", "r2")
	if cidr.Kind != KindCIDR {
		t.Fatalf("CIDR rule Kind = %v, want KindCIDR", cidr.Kind)
	}
	if cidr.Prefix.String() != "203.0.113.0/24" {
		t.Fatalf("CIDR rule Prefix = %q, want %q", cidr.Prefix.String(), "203.0.113.0/24")
	}
	if !slices.Equal(cidr.Reasons, []string{"r1", "r2"}) {
		t.Fatalf("CIDR rule Reasons = %v, want %v", cidr.Reasons, []string{"r1", "r2"})
	}

	mapped := NewCIDRRule(netip.MustParsePrefix("::ffff:198.51.100.7/120"), "m")
	if mapped.Prefix.String() != "198.51.100.0/24" {
		t.Fatalf("mapped CIDR rule Prefix = %q, want %q", mapped.Prefix.String(), "198.51.100.0/24")
	}

	ua := NewUserAgentRule("BadBot/1.0", "ua")
	if ua.Kind != KindUserAgent {
		t.Fatalf("User-Agent rule Kind = %v, want KindUserAgent", ua.Kind)
	}
	if ua.UserAgent != "BadBot/1.0" {
		t.Fatalf("User-Agent rule UserAgent = %q, want %q", ua.UserAgent, "BadBot/1.0")
	}
	if !slices.Equal(ua.Reasons, []string{"ua"}) {
		t.Fatalf("User-Agent rule Reasons = %v, want %v", ua.Reasons, []string{"ua"})
	}
}
