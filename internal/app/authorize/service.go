// Package authorize evaluates a request through the deny Ruleset and then the
// optional policy DSL.
package authorize

import (
	"time"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

// RulesetReader supplies the current immutable Ruleset (satisfied by store.Store).
type RulesetReader interface {
	Load() *acl.Ruleset
}

// PolicyObserver receives Policy rule matches during evaluation and one
// observation for every actual Policy evaluation.
type PolicyObserver interface {
	policy.PolicyRuleMatchSink
	ObservePolicyEvaluation(policy.Evaluation, time.Duration)
}

type Service struct {
	reader   RulesetReader
	policy   *policy.Compiled
	observer PolicyObserver
}

func New(reader RulesetReader, compiled *policy.Compiled, observer PolicyObserver) *Service {
	return &Service{reader: reader, policy: compiled, observer: observer}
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
	if s.policy == nil || s.policy.PolicyRuleCount() == 0 {
		return acl.Allow()
	}
	if s.observer == nil {
		return s.policy.Evaluate(identity)
	}
	start := time.Now()
	evaluation := s.policy.EvaluateObserved(identity, s.observer)
	s.observer.ObservePolicyEvaluation(evaluation, time.Since(start))
	return evaluation.Decision
}
