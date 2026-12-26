package app

import (
	"github.com/ht4w5/nauthd/internal/app/authorize"
	"github.com/ht4w5/nauthd/internal/domain/policy"
	"github.com/ht4w5/nauthd/internal/infra/metrics"
)

// policyMetricsObserver adapts Policy evaluation observations to Prometheus
// metrics.
type policyMetricsObserver struct {
	metrics *metrics.PolicyMetrics
}

func newPolicyMetricsObserver(registry *metrics.Registry, compiled *policy.Compiled) authorize.PolicyObserver {
	if registry == nil {
		return nil
	}
	return &policyMetricsObserver{
		metrics: registry.NewPolicyMetrics(compiled),
	}
}

func (o *policyMetricsObserver) ObservePolicyEvaluation(observation authorize.PolicyObservation) {
	if o == nil || o.metrics == nil {
		return
	}
	o.metrics.ObservePolicyEvaluation(observation.Evaluation, observation.Duration)
}
