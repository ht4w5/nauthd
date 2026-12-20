package app

import (
	"github.com/ht4w5/nauthd/internal/app/refresh"
	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/infra/metrics"
)

// refreshMetricsObserver adapts Refresh and HTTP Source observations to
// Prometheus metrics.
type refreshMetricsObserver struct {
	metrics *metrics.RefreshMetrics
}

func newRefreshMetricsObserver(registry *metrics.Registry, httpSources []string, activeRuleset func() *acl.Ruleset) *refreshMetricsObserver {
	if registry == nil {
		return nil
	}
	return &refreshMetricsObserver{
		metrics: registry.NewRefreshMetrics(httpSources, activeRuleset),
	}
}

func (o *refreshMetricsObserver) RefreshStarted(refresh.RefreshStarted) {}

func (o *refreshMetricsObserver) RefreshSucceeded(ev refresh.RefreshSucceeded) {
	if o == nil || o.metrics == nil {
		return
	}
	o.metrics.ObserveRefreshSuccess(ev.Time, ev.Duration)
	for _, result := range ev.SourceResults {
		if !result.HTTP {
			continue
		}
		o.metrics.SetSourceRulesSkippedLastRefresh(result.Source, result.Skipped)
	}
}

func (o *refreshMetricsObserver) RefreshFailed(ev refresh.RefreshFailed) {
	if o == nil || o.metrics == nil {
		return
	}
	o.metrics.ObserveRefreshFailure(ev.Time, ev.Duration)
}

func (o *refreshMetricsObserver) SourceLoaded(ev refresh.SourceLoaded) {
	if o == nil || o.metrics == nil || !ev.HTTP {
		return
	}
	o.metrics.SetSourceLastSuccess(ev.Source, ev.Time)
}

func (o *refreshMetricsObserver) SourceWarning(refresh.SourceWarning) {}

func (o *refreshMetricsObserver) SourceRulesSkipped(refresh.SourceRulesSkipped) {}

func (o *refreshMetricsObserver) SourceFetchAttempt(ev refresh.SourceFetchAttempt) {
	if o == nil || o.metrics == nil {
		return
	}
	o.metrics.ObserveSourceFetchAttempt(ev.Source, ev.Duration, ev.Err != nil)
}

func (o *refreshMetricsObserver) SourceFetchRetry(ev refresh.SourceFetchRetry) {
	if o == nil || o.metrics == nil {
		return
	}
	o.metrics.ObserveSourceFetchRetry(ev.Source)
}
