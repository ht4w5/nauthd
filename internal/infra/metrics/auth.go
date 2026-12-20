package metrics

import (
	"time"

	vmetrics "github.com/VictoriaMetrics/metrics"
)

var authRequestDurationBuckets = []float64{
	0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005,
	0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2,
}

// AuthMetrics holds auth handler request counters and latency observations.
type AuthMetrics struct {
	allow           *vmetrics.Counter
	deny            *vmetrics.Counter
	invalidIdentity *vmetrics.Counter
	duration        *vmetrics.PrometheusHistogram
}

// NewAuthMetrics registers the auth request counter series and duration
// histogram in the private set.
func (r *Registry) NewAuthMetrics() *AuthMetrics {
	return &AuthMetrics{
		allow:           r.set.NewCounter(`nauthd_auth_requests_total{outcome="allow"}`),
		deny:            r.set.NewCounter(`nauthd_auth_requests_total{outcome="deny"}`),
		invalidIdentity: r.set.NewCounter(`nauthd_auth_requests_total{outcome="invalid_identity"}`),
		duration:        r.set.NewPrometheusHistogramExt("nauthd_auth_request_duration_seconds", authRequestDurationBuckets),
	}
}

func (m *AuthMetrics) ObserveAllow(duration time.Duration) {
	if m == nil {
		return
	}
	m.observe(m.allow, duration)
}

func (m *AuthMetrics) ObserveDeny(duration time.Duration) {
	if m == nil {
		return
	}
	m.observe(m.deny, duration)
}

func (m *AuthMetrics) ObserveInvalidIdentity(duration time.Duration) {
	if m == nil {
		return
	}
	m.observe(m.invalidIdentity, duration)
}

func (m *AuthMetrics) observe(counter *vmetrics.Counter, duration time.Duration) {
	counter.Inc()
	m.duration.Update(duration.Seconds())
}
