// Package authorize evaluates a request through the deny Ruleset and then the
// optional policy DSL.
package authorize

import (
	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

// RulesetReader supplies the current immutable Ruleset (satisfied by store.Store).
type RulesetReader interface {
	Load() *acl.Ruleset
}

type Service struct {
	reader RulesetReader
	policy *policy.Compiled
}

func New(reader RulesetReader, compiled *policy.Compiled) *Service {
	return &Service{reader: reader, policy: compiled}
}

func (s *Service) Decide(identity client.Identity) acl.Decision {
	if s == nil || !identity.IP.IsValid() {
		return acl.Allow()
	}
	if s.reader != nil {
		if ruleset := s.reader.Load(); ruleset != nil {
			match := ruleset.Evaluate(identity.IP, identity.UserAgent)
			if match.Whitelisted || !match.Decision.Allowed {
				return match.Decision
			}
		}
	}
	if s.policy == nil {
		return acl.Allow()
	}
	return s.policy.Evaluate(identity)
}
