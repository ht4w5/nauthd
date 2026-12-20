// Package authorize evaluates a Client identity against the current Ruleset.
package authorize

import (
	"net/netip"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

// RulesetReader supplies the current immutable Ruleset (satisfied by store.Store).
type RulesetReader interface {
	Load() *acl.Ruleset
}

type Service struct {
	reader RulesetReader
}

func New(reader RulesetReader) *Service {
	return &Service{reader: reader}
}

func (s *Service) Decide(ip netip.Addr, userAgent string) acl.Decision {
	if s == nil || s.reader == nil {
		return acl.Allow()
	}
	ruleset := s.reader.Load()
	if ruleset == nil {
		return acl.Allow()
	}
	return ruleset.Match(ip, userAgent)
}
