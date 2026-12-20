// Package refresh fetches every Source, merges its Rules into a new immutable
// Ruleset, and swaps it into the store only when the whole Refresh succeeds.
package refresh

import (
	"context"
	"fmt"
	"net/netip"
	"time"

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
	Observer             Observer
}

type Service struct {
	store                RulesetSwapper
	sources              []Source
	whitelist            []netip.Prefix
	maxRejectReasonBytes int
	interval             time.Duration
	observer             Observer
}

func New(store RulesetSwapper, cfg Config) *Service {
	interval := cfg.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	observer := cfg.Observer
	if observer == nil {
		observer = NopObserver{}
	}
	return &Service{
		store:                store,
		sources:              cfg.Sources,
		whitelist:            cfg.Whitelist,
		maxRejectReasonBytes: cfg.MaxRejectReasonBytes,
		interval:             interval,
		observer:             observer,
	}
}

// Refresh loads all Sources, builds a new Ruleset, and swaps it in. Any Source
// failure aborts the Refresh and leaves the current Ruleset untouched.
func (s *Service) Refresh(ctx context.Context) error {
	started := time.Now()
	s.observer.RefreshStarted(RefreshStarted{Time: started})
	rules := make([]acl.Rule, 0)
	sourceResults := make([]SourceResult, 0, len(s.sources))
	for _, src := range s.sources {
		loadStarted := time.Now()
		res, err := src.Load(ctx)
		loadedAt := time.Now()
		httpSource := isHTTPSource(src)
		for _, warning := range res.Warnings {
			s.observer.SourceWarning(SourceWarning{
				Time:    loadedAt,
				Source:  src.Name(),
				Warning: warning,
			})
		}
		if res.Skipped > 0 {
			s.observer.SourceRulesSkipped(SourceRulesSkipped{
				Time:    loadedAt,
				Source:  src.Name(),
				Rules:   len(res.Rules),
				Skipped: res.Skipped,
			})
		}
		if err != nil {
			wrapped := fmt.Errorf("source %q: %w", src.Name(), err)
			if ctx.Err() == nil {
				s.observer.RefreshFailed(RefreshFailed{
					Time:     loadedAt,
					Duration: time.Since(started),
					Source:   src.Name(),
					Err:      wrapped,
				})
			}
			return wrapped
		}
		s.observer.SourceLoaded(SourceLoaded{
			Time:     loadedAt,
			Source:   src.Name(),
			HTTP:     httpSource,
			Rules:    len(res.Rules),
			Skipped:  res.Skipped,
			Duration: loadedAt.Sub(loadStarted),
		})
		sourceResults = append(sourceResults, SourceResult{
			Source:  src.Name(),
			HTTP:    httpSource,
			Rules:   len(res.Rules),
			Skipped: res.Skipped,
		})
		rules = append(rules, res.Rules...)
	}
	ruleset := acl.NewRuleset(rules, s.whitelist, s.maxRejectReasonBytes)
	s.store.Swap(ruleset)
	s.observer.RefreshSucceeded(RefreshSucceeded{
		Time:          time.Now(),
		Duration:      time.Since(started),
		Rules:         len(rules),
		Sources:       len(s.sources),
		SourceResults: sourceResults,
	})
	return nil
}

func isHTTPSource(src Source) bool {
	h, ok := src.(interface{ IsHTTPSource() bool })
	return ok && h.IsHTTPSource()
}

// Run performs the initial Refresh in the background and then refreshes on a
// fixed interval. Refreshes are serialized: ticks that fire while a Refresh is
// still running are skipped rather than queued. Errors are logged and keep the
// last-good Ruleset active.
func (s *Service) Run(ctx context.Context) {
	refreshAndLog := func() {
		_ = s.Refresh(ctx)
	}
	refreshAndLog()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		refreshAndLog()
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
