package metrics

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	vmetrics "github.com/VictoriaMetrics/metrics"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

var refreshDurationBuckets = []float64{
	0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
	1, 2.5, 5, 10, 30, 60,
}

var sourceFetchDurationBuckets = []float64{
	0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
	1, 2.5, 5, 10, 30, 60,
}

// RefreshMetrics holds Refresh, active Ruleset, and per-HTTP-Source metrics.
type RefreshMetrics struct {
	success         *vmetrics.Counter
	failure         *vmetrics.Counter
	duration        *vmetrics.PrometheusHistogram
	lastSuccessNano atomic.Int64
	lastFailureNano atomic.Int64
	sources         map[string]*SourceMetrics
}

// SourceMetrics holds fetch and freshness metrics for one configured HTTP Source.
type SourceMetrics struct {
	attempts           *vmetrics.Counter
	errors             *vmetrics.Counter
	retries            *vmetrics.Counter
	duration           *vmetrics.PrometheusHistogram
	lastSuccessNano    atomic.Int64
	skippedLastRefresh atomic.Int64
}

// NewRefreshMetrics registers Refresh, Ruleset gauge, and configured HTTP Source
// series in the private set. activeRuleset is called during scrapes to read the
// currently active immutable Ruleset snapshot.
func (r *Registry) NewRefreshMetrics(httpSources []string, activeRuleset func() *acl.Ruleset) *RefreshMetrics {
	m := &RefreshMetrics{
		success:  r.set.NewCounter(`nauthd_refresh_total{outcome="success"}`),
		failure:  r.set.NewCounter(`nauthd_refresh_total{outcome="failure"}`),
		duration: r.set.NewPrometheusHistogramExt("nauthd_refresh_duration_seconds", refreshDurationBuckets),
		sources:  make(map[string]*SourceMetrics, len(httpSources)),
	}
	r.set.NewGauge("nauthd_refresh_last_success_timestamp_seconds", func() float64 {
		return float64(m.lastSuccessNano.Load()) / 1e9
	})
	r.set.NewGauge("nauthd_refresh_last_failure_timestamp_seconds", func() float64 {
		return float64(m.lastFailureNano.Load()) / 1e9
	})
	r.set.NewGauge("nauthd_rules", func() float64 {
		if activeRuleset == nil {
			return 0
		}
		return float64(len(activeRuleset().Rules()))
	})
	r.set.NewGauge("nauthd_whitelist_entries", func() float64 {
		if activeRuleset == nil {
			return 0
		}
		return float64(len(activeRuleset().Whitelist()))
	})
	for _, name := range httpSources {
		if _, dup := m.sources[name]; dup {
			continue
		}
		m.sources[name] = newSourceMetrics(r.set, name)
	}
	return m
}

func newSourceMetrics(set *vmetrics.Set, source string) *SourceMetrics {
	tag := fmt.Sprintf(`{source="%s"}`, escapeLabelValue(source))
	m := &SourceMetrics{
		attempts: set.NewCounter("nauthd_source_fetch_attempts_total" + tag),
		errors:   set.NewCounter("nauthd_source_fetch_errors_total" + tag),
		retries:  set.NewCounter("nauthd_source_fetch_retries_total" + tag),
		duration: set.NewPrometheusHistogramExt("nauthd_source_fetch_duration_seconds"+tag, sourceFetchDurationBuckets),
	}
	set.NewGauge("nauthd_source_last_success_timestamp_seconds"+tag, func() float64 {
		return float64(m.lastSuccessNano.Load()) / 1e9
	})
	set.NewGauge("nauthd_source_rules_skipped_last_refresh"+tag, func() float64 {
		return float64(m.skippedLastRefresh.Load())
	})
	return m
}

func escapeLabelValue(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func timestampNanos(at time.Time) int64 {
	if at.IsZero() {
		at = time.Now()
	}
	return at.UnixNano()
}

func (m *RefreshMetrics) source(name string) *SourceMetrics {
	if m == nil {
		return nil
	}
	return m.sources[name]
}

// ObserveRefreshSuccess records a successful Refresh and its swap timestamp.
func (m *RefreshMetrics) ObserveRefreshSuccess(at time.Time, duration time.Duration) {
	if m == nil {
		return
	}
	m.success.Inc()
	m.duration.Update(duration.Seconds())
	m.lastSuccessNano.Store(timestampNanos(at))
}

// ObserveRefreshFailure records a failed Refresh and its failure timestamp.
func (m *RefreshMetrics) ObserveRefreshFailure(at time.Time, duration time.Duration) {
	if m == nil {
		return
	}
	m.failure.Inc()
	m.duration.Update(duration.Seconds())
	m.lastFailureNano.Store(timestampNanos(at))
}

// SetSourceLastSuccess records a successful HTTP Source load.
func (m *RefreshMetrics) SetSourceLastSuccess(source string, at time.Time) {
	sm := m.source(source)
	if sm == nil {
		return
	}
	sm.lastSuccessNano.Store(timestampNanos(at))
}

// SetSourceRulesSkippedLastRefresh records skipped Rules committed by a
// successful Refresh swap for an HTTP Source.
func (m *RefreshMetrics) SetSourceRulesSkippedLastRefresh(source string, skipped int) {
	sm := m.source(source)
	if sm == nil {
		return
	}
	sm.skippedLastRefresh.Store(int64(skipped))
}

// ObserveSourceFetchAttempt records one actual HTTP fetch attempt.
func (m *RefreshMetrics) ObserveSourceFetchAttempt(source string, duration time.Duration, failed bool) {
	sm := m.source(source)
	if sm == nil {
		return
	}
	sm.attempts.Inc()
	sm.duration.Update(duration.Seconds())
	if failed {
		sm.errors.Inc()
	}
}

// ObserveSourceFetchRetry records one scheduled HTTP Source retry.
func (m *RefreshMetrics) ObserveSourceFetchRetry(source string) {
	sm := m.source(source)
	if sm == nil {
		return
	}
	sm.retries.Inc()
}
