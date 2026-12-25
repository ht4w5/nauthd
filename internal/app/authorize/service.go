// Package authorize evaluates a request through the deny Ruleset and then the
// optional policy DSL.
package authorize

import (
	"net/netip"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

// RulesetReader supplies the current immutable Ruleset (satisfied by store.Store).
type RulesetReader interface {
	Load() *acl.Ruleset
}

type Service struct {
	reader RulesetReader
	policy *policy.Program
}

func New(reader RulesetReader, program *policy.Program) *Service {
	return &Service{reader: reader, policy: program}
}

func (s *Service) Decide(ip netip.Addr, uri, userAgent string) acl.Decision {
	if s == nil {
		return acl.Allow()
	}
	if s.reader != nil {
		if ruleset := s.reader.Load(); ruleset != nil {
			evaluation := ruleset.Evaluate(ip, userAgent)
			if evaluation.Whitelisted || !evaluation.Decision.Allowed {
				return evaluation.Decision
			}
		}
	}
	if s.policy == nil {
		return acl.Allow()
	}
	result := s.policy.Evaluate(policy.Request{IP: ip, URI: uri, Agent: userAgent})
	if !result.Allowed {
		return acl.Deny(result.RejectReason)
	}
	return acl.AllowWithBandwidth(result.Bandwidth)
}
