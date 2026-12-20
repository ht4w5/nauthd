package refresh

import "time"

// SourceResult summarizes one Source's contribution to a successful Refresh.
type SourceResult struct {
	Source  string
	HTTP    bool
	Rules   int
	Skipped int
}

// RefreshStarted reports the beginning of a Refresh cycle.
type RefreshStarted struct {
	Time time.Time
}

// RefreshSucceeded reports a completed Refresh and its atomic swap. SourceResults
// carries per-Source counts so observers can update swap-consistent metrics.
type RefreshSucceeded struct {
	Time          time.Time
	Duration      time.Duration
	Rules         int
	Sources       int
	SourceResults []SourceResult
}

// RefreshFailed reports an aborted Refresh that kept the previous Ruleset.
type RefreshFailed struct {
	Time     time.Time
	Duration time.Duration
	Source   string
	Err      error
}

// SourceLoaded reports one Source that loaded successfully during a Refresh.
type SourceLoaded struct {
	Time     time.Time
	Source   string
	HTTP     bool
	Rules    int
	Skipped  int
	Duration time.Duration
}

// SourceWarning reports a malformed-entry warning produced by a Source parser.
type SourceWarning struct {
	Time    time.Time
	Source  string
	Warning string
}

// SourceRulesSkipped reports the skipped-rule count for a Source in one load.
type SourceRulesSkipped struct {
	Time    time.Time
	Source  string
	Rules   int
	Skipped int
}

// SourceFetchAttempt reports one actual HTTP fetch attempt from an HTTP Source.
// Attempt is 1-based and MaxAttempts is retries+1. StatusCode is 0 when no HTTP
// response was received.
type SourceFetchAttempt struct {
	Time        time.Time
	Source      string
	Attempt     int
	MaxAttempts int
	StatusCode  int
	Err         error
	Duration    time.Duration
}

// SourceFetchRetry reports a retry scheduled after a failed HTTP fetch attempt.
// Attempt is the 1-based attempt that just failed.
type SourceFetchRetry struct {
	Time        time.Time
	Source      string
	Attempt     int
	MaxAttempts int
	Backoff     time.Duration
	StatusCode  int
	Err         error
}

// Observer receives Refresh and HTTP Source outcomes. Implementations live in
// the application composition layer; domain and source logic depend only on
// this interface.
type Observer interface {
	RefreshStarted(RefreshStarted)
	RefreshSucceeded(RefreshSucceeded)
	RefreshFailed(RefreshFailed)
	SourceLoaded(SourceLoaded)
	SourceWarning(SourceWarning)
	SourceRulesSkipped(SourceRulesSkipped)
	SourceFetchAttempt(SourceFetchAttempt)
	SourceFetchRetry(SourceFetchRetry)
}

// NopObserver discards all observations.
type NopObserver struct{}

func (NopObserver) RefreshStarted(RefreshStarted)         {}
func (NopObserver) RefreshSucceeded(RefreshSucceeded)     {}
func (NopObserver) RefreshFailed(RefreshFailed)           {}
func (NopObserver) SourceLoaded(SourceLoaded)             {}
func (NopObserver) SourceWarning(SourceWarning)           {}
func (NopObserver) SourceRulesSkipped(SourceRulesSkipped) {}
func (NopObserver) SourceFetchAttempt(SourceFetchAttempt) {}
func (NopObserver) SourceFetchRetry(SourceFetchRetry)     {}
