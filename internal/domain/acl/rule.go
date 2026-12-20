package acl

import (
	"fmt"
	"net/netip"
	"strings"
)

type Kind uint8

const (
	KindCIDR Kind = iota + 1
	KindUserAgent
)

// Rule is a deny condition for one target with one or more resolved reasons.
type Rule struct {
	Kind      Kind
	Prefix    netip.Prefix
	UserAgent string
	Reasons   []string
}

func NewCIDRRule(prefix netip.Prefix, reasons ...string) Rule {
	return Rule{Kind: KindCIDR, Prefix: NormalizePrefix(prefix), Reasons: reasons}
}

func NewUserAgentRule(userAgent string, reasons ...string) Rule {
	return Rule{Kind: KindUserAgent, UserAgent: userAgent, Reasons: reasons}
}

// NormalizePrefix masks the prefix and converts IPv4-mapped IPv6 prefixes to
// IPv4 so both CIDR rules and clients use the same address family.
func NormalizePrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return netip.Prefix{}
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// ParsePrefix parses a CIDR prefix, normalising IPv4-mapped IPv6 prefixes.
func ParsePrefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	p = NormalizePrefix(p)
	if !p.IsValid() {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", raw)
	}
	return p, nil
}

// ParseTarget parses an IP address or CIDR prefix target.
func ParseTarget(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if p, err := ParsePrefix(raw); err == nil {
		return p, nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP/CIDR target %q", raw)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid IP/CIDR target %q: zone not allowed", raw)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
