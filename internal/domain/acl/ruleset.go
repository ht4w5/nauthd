package acl

import "net/netip"

// Decision is the outcome of evaluating a Client identity against a Ruleset.
type Decision struct {
	Allowed      bool
	RejectReason string
}

func Allow() Decision { return Decision{Allowed: true} }

func Deny(reason string) Decision { return Decision{Allowed: false, RejectReason: reason} }

// Ruleset is an immutable snapshot of merged deny Rules, the Whitelist, and
// the reject reason byte cap.
type Ruleset struct {
	denyIP    *ipIndex
	denyUA    *uaIndex
	whitelist *prefixSetIndex
	maxBytes  int
}

func NewRuleset(rules []Rule, whitelist []netip.Prefix, maxRejectReasonBytes int) *Ruleset {
	if maxRejectReasonBytes <= 0 {
		maxRejectReasonBytes = DefaultMaxRejectReasonBytes
	}
	return &Ruleset{
		denyIP:    newIPIndex(rules, maxRejectReasonBytes),
		denyUA:    newUAIndex(rules, maxRejectReasonBytes),
		whitelist: newPrefixSetIndex(whitelist),
		maxBytes:  maxRejectReasonBytes,
	}
}

func (r *Ruleset) Match(ip netip.Addr, userAgent string) Decision {
	if r == nil || !ip.IsValid() {
		return Allow()
	}
	ip = ip.Unmap()
	if r.whitelist.matches(ip) {
		return Allow()
	}
	ipReasons, ipMatched := r.denyIP.lookup(ip)
	uaReasons, uaMatched := r.denyUA.lookup(userAgent)
	switch {
	case len(ipReasons) == 0 && len(uaReasons) == 0:
		return Allow()
	case len(uaReasons) == 0:
		return Deny(ipMatched)
	case len(ipReasons) == 0:
		return Deny(uaMatched)
	default:
		merged := MergeSortedReasons(ipReasons, uaReasons)
		return Deny(JoinSortedReasons(merged, r.maxBytes))
	}
}
