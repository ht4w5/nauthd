// Package store holds the current immutable Ruleset behind an atomic pointer.
package store

import (
	"sync/atomic"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

type Store struct {
	current atomic.Pointer[acl.Ruleset]
}

// New returns a Store serving initial, or an empty allow-all Ruleset when
// initial is nil.
func New(initial *acl.Ruleset) *Store {
	if initial == nil {
		initial = acl.NewRuleset(nil, nil, acl.DefaultMaxRejectReasonBytes)
	}
	s := &Store{}
	s.current.Store(initial)
	return s
}

func (s *Store) Load() *acl.Ruleset {
	return s.current.Load()
}

func (s *Store) Current() *acl.Ruleset {
	return s.current.Load()
}

func (s *Store) Swap(ruleset *acl.Ruleset) {
	if ruleset != nil {
		s.current.Store(ruleset)
	}
}

func (s *Store) Store(ruleset *acl.Ruleset) {
	s.Swap(ruleset)
}
