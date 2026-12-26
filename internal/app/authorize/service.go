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

// PolicyObservation records one actual Policy evaluation.
type PolicyObservation struct {
	Duration   time.Duration
	Evaluation policy.Evaluation
}

// PolicyObserver receives one observation for every actual Policy evaluation.
type PolicyObserver interface {
	ObservePolicyEvaluation(PolicyObservation)
}

type Service struct {
	reader   RulesetReader
	policy   *policy.Compiled
	observer PolicyObserver
}

func New(reader RulesetReader, compiled *policy.Compiled, observers ...PolicyObserver) *Service {
	s := &Service{reader: reader, policy: compiled}
	for _, observer := range observers {
		if observer != nil {
			s.observer = observer
			break
		}
	}
	return s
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
	if s.policy == nil || s.policy.RuleCount() == 0 {
		return acl.Allow()
	}
	start := time.Now()
	evaluation := s.policy.EvaluateDetailed(identity)
	duration := time.Since(start)
	if s.observer != nil {
		s.observer.ObservePolicyEvaluation(PolicyObservation{
			Duration:   duration,
			Evaluation: evaluation,
		})
	}
	return evaluation.Decision
}
