package acl

import (
	"net/netip"
	"sort"
)

func canonicalRules(rules []Rule) []Rule {
	ipReasons := make(map[netip.Prefix][]string)
	uaReasons := make(map[string][]string)
	for _, rule := range rules {
		switch rule.Kind {
		case KindCIDR:
			prefix := NormalizePrefix(rule.Prefix)
			if !prefix.IsValid() {
				continue
			}
			ipReasons[prefix] = append(ipReasons[prefix], rule.Reasons...)
		case KindUserAgent:
			if rule.UserAgent == "" {
				continue
			}
			uaReasons[rule.UserAgent] = append(uaReasons[rule.UserAgent], rule.Reasons...)
		}
	}

	prefixes := make([]netip.Prefix, 0, len(ipReasons))
	for prefix := range ipReasons {
		prefixes = append(prefixes, prefix)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if cmp := prefixes[i].Addr().Compare(prefixes[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})

	userAgents := make([]string, 0, len(uaReasons))
	for ua := range uaReasons {
		userAgents = append(userAgents, ua)
	}
	sort.Strings(userAgents)

	out := make([]Rule, 0, len(prefixes)+len(userAgents))
	for _, prefix := range prefixes {
		out = append(out, Rule{
			Kind:    KindCIDR,
			Prefix:  prefix,
			Reasons: nonNilReasons(sortedUnique(ipReasons[prefix])),
		})
	}
	for _, ua := range userAgents {
		out = append(out, Rule{
			Kind:      KindUserAgent,
			UserAgent: ua,
			Reasons:   nonNilReasons(sortedUnique(uaReasons[ua])),
		})
	}
	return out
}

func canonicalWhitelist(prefixes []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		normalized := NormalizePrefix(prefix)
		if !normalized.IsValid() {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].String() < out[j].String()
	})
	return out
}

func nonNilReasons(reasons []string) []string {
	if reasons == nil {
		return []string{}
	}
	return reasons
}
