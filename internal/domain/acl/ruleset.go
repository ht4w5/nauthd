package acl

import "net/netip"

// Decision is the outcome of evaluating a Client identity against a Ruleset
// and, when allowed, the optional post-Ruleset DSL pipeline.
type Decision struct {
	Allowed        bool
	RejectReason   string
	BandwidthLimit int64
}

func Allow() Decision { return Decision{Allowed: true} }

// AllowWithBandwidth returns an allow Decision carrying a bytes-per-second
// bandwidth limit for nginx.
func AllowWithBandwidth(bytesPerSecond int64) Decision {
	return Decision{Allowed: true, BandwidthLimit: bytesPerSecond}
}

func Deny(reason string) Decision { return Decision{Allowed: false, RejectReason: reason} }

// Ruleset is an immutable snapshot of merged deny Rules, the Whitelist, and
// the reject reason byte cap.
type Ruleset struct {
	denyIP         *ipIndex
	denyUA         *uaIndex
	whitelist      *prefixSetIndex
	canonicalRules []Rule
	whitelistDump  []netip.Prefix
	maxBytes       int
}

func NewRuleset(rules []Rule, whitelist []netip.Prefix, maxRejectReasonBytes int) *Ruleset {
	if maxRejectReasonBytes <= 0 {
		maxRejectReasonBytes = DefaultMaxRejectReasonBytes
	}
	return &Ruleset{
		denyIP:         newIPIndex(rules, maxRejectReasonBytes),
		denyUA:         newUAIndex(rules, maxRejectReasonBytes),
		whitelist:      newPrefixSetIndex(whitelist),
		canonicalRules: canonicalRules(rules),
		whitelistDump:  canonicalWhitelist(whitelist),
		maxBytes:       maxRejectReasonBytes,
	}
}

// Rules returns a deep copy of the canonical merged Rules in deterministic
// order: CIDR Rules by address then prefix length, followed by User-Agent
// Rules sorted lexicographically by target.
func (r *Ruleset) Rules() []Rule {
	if r == nil {
		return []Rule{}
	}
	out := make([]Rule, len(r.canonicalRules))
	for i, rule := range r.canonicalRules {
		out[i] = rule
		out[i].Reasons = make([]string, len(rule.Reasons))
		copy(out[i].Reasons, rule.Reasons)
	}
	return out
}

// Whitelist returns a copy of the normalized, sorted, deduplicated Whitelist.
func (r *Ruleset) Whitelist() []netip.Prefix {
	if r == nil {
		return []netip.Prefix{}
	}
	out := make([]netip.Prefix, len(r.whitelistDump))
	copy(out, r.whitelistDump)
	return out
}

// RuleCount returns the number of canonical merged Rules without copying the
// underlying snapshot.
func (r *Ruleset) RuleCount() int {
	if r == nil {
		return 0
	}
	return len(r.canonicalRules)
}

// WhitelistCount returns the number of canonical Whitelist entries without
// copying the underlying snapshot.
func (r *Ruleset) WhitelistCount() int {
	if r == nil {
		return 0
	}
	return len(r.whitelistDump)
}

// MaxRejectReasonBytes returns the reject reason byte cap enforced by this
// Ruleset for Decision evaluation.
func (r *Ruleset) MaxRejectReasonBytes() int {
	if r == nil {
		return DefaultMaxRejectReasonBytes
	}
	return r.maxBytes
}

// RulesetMatch classifies how a Client identity matched a Ruleset.
type RulesetMatch struct {
	Decision    Decision
	Whitelisted bool
}

// Evaluate matches ip and userAgent against the Ruleset and reports whether
// the Whitelist matched separately from a no-Rule-match allow.
func (r *Ruleset) Evaluate(ip netip.Addr, userAgent string) RulesetMatch {
	if r == nil || !ip.IsValid() {
		return RulesetMatch{Decision: Allow()}
	}
	ip = ip.Unmap()
	if r.whitelist.matches(ip) {
		return RulesetMatch{Decision: Allow(), Whitelisted: true}
	}
	ipReasons, ipMatched := r.denyIP.lookup(ip)
	uaReasons, uaMatched := r.denyUA.lookup(userAgent)
	switch {
	case len(ipReasons) == 0 && len(uaReasons) == 0:
		return RulesetMatch{Decision: Allow()}
	case len(uaReasons) == 0:
		return RulesetMatch{Decision: Deny(ipMatched)}
	case len(ipReasons) == 0:
		return RulesetMatch{Decision: Deny(uaMatched)}
	default:
		merged := MergeSortedReasons(ipReasons, uaReasons)
		return RulesetMatch{Decision: Deny(JoinSortedReasons(merged, r.maxBytes))}
	}
}

func (r *Ruleset) Match(ip netip.Addr, userAgent string) Decision {
	return r.Evaluate(ip, userAgent).Decision
}
