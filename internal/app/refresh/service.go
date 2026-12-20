// Package refresh fetches every Source, merges its Rules into a new immutable
// Ruleset, and swaps it into the store only when the whole Refresh succeeds.
package refresh

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

// Result is the outcome of loading one Source.
type Result struct {
	Rules    []acl.Rule
	Skipped  int
	Warnings []string
}

// Source is an origin of deny Rules: inline config or an HTTP endpoint.
type Source interface {
	Name() string
	Load(ctx context.Context) (Result, error)
}

// RulesetSwapper atomically replaces the active Ruleset.
type RulesetSwapper interface {
	Swap(*acl.Ruleset)
}

type Config struct {
	Sources              []Source
	Whitelist            []netip.Prefix
	MaxRejectReasonBytes int
	Interval             time.Duration
	Logger               zerolog.Logger
}

type Service struct {
	store                RulesetSwapper
	sources              []Source
	whitelist            []netip.Prefix
	maxRejectReasonBytes int
	interval             time.Duration
	logger               zerolog.Logger
}

func New(store RulesetSwapper, cfg Config) *Service {
	interval := cfg.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	return &Service{
		store:                store,
		sources:              cfg.Sources,
		whitelist:            cfg.Whitelist,
		maxRejectReasonBytes: cfg.MaxRejectReasonBytes,
		interval:             interval,
		logger:               cfg.Logger,
	}
}

// Refresh loads all Sources, builds a new Ruleset, and swaps it in. Any Source
// failure aborts the Refresh and leaves the current Ruleset untouched.
func (s *Service) Refresh(ctx context.Context) error {
	rules := make([]acl.Rule, 0)
	for _, src := range s.sources {
		res, err := src.Load(ctx)
		for _, warning := range res.Warnings {
			s.logger.Warn().Str("source", src.Name()).Msg(warning)
		}
		if res.Skipped > 0 {
			s.logger.Warn().
				Str("source", src.Name()).
				Int("skipped", res.Skipped).
				Int("rules", len(res.Rules)).
				Msg("skipped malformed source entries")
		}
		if err != nil {
			return fmt.Errorf("source %q: %w", src.Name(), err)
		}
		rules = append(rules, res.Rules...)
	}
	ruleset := acl.NewRuleset(rules, s.whitelist, s.maxRejectReasonBytes)
	s.store.Swap(ruleset)
	s.logger.Debug().
		Int("rules", len(rules)).
		Int("sources", len(s.sources)).
		Msg("ruleset refreshed")
	return nil
}

// Run performs the initial Refresh in the background and then refreshes on a
// fixed interval. Refreshes are serialized: ticks that fire while a Refresh is
// still running are skipped rather than queued. Errors are logged and keep the
// last-good Ruleset active.
func (s *Service) Run(ctx context.Context) {
	if err := s.Refresh(ctx); err != nil && ctx.Err() == nil {
		s.logger.Error().Err(err).Msg("refresh failed; keeping previous ruleset")
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := s.Refresh(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error().Err(err).Msg("refresh failed; keeping previous ruleset")
		}
		// Drop any ticks that fired while the Refresh was still running.
		for {
			select {
			case <-ticker.C:
			default:
				goto nextTick
			}
		}
	nextTick:
	}
}
