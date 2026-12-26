package metrics

import (
	"fmt"
	"time"

	vmetrics "github.com/VictoriaMetrics/metrics"

	"github.com/ht4w5/nauthd/internal/domain/policy"
)

var policyDurationBuckets = []float64{
	0.0000001, 0.00000025, 0.0000005, 0.000001,
	0.0000025, 0.000005, 0.00001, 0.000025,
	0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005,
}

// PolicyMetrics holds Policy evaluation counters, latency, and configured size
// gauges.
type PolicyMetrics struct {
	allow            *vmetrics.Counter
	deny             *vmetrics.Counter
	defaultAllow     *vmetrics.Counter
	duration         *vmetrics.PrometheusHistogram
	bandwidthLimited *vmetrics.Counter
	ruleMatches      map[string]*vmetrics.Counter
}

// NewPolicyMetrics registers Policy evaluation series in the private set.
// Per-rule match series are pre-registered for each configured Policy rule.
func (r *Registry) NewPolicyMetrics(compiled *policy.Compiled) *PolicyMetrics {
	m := &PolicyMetrics{
		allow:            r.set.NewCounter(`nauthd_policy_evaluations_total{outcome="allow"}`),
		deny:             r.set.NewCounter(`nauthd_policy_evaluations_total{outcome="deny"}`),
		defaultAllow:     r.set.NewCounter(`nauthd_policy_evaluations_total{outcome="default_allow"}`),
		duration:         r.set.NewPrometheusHistogramExt("nauthd_policy_evaluation_duration_seconds", policyDurationBuckets),
		bandwidthLimited: r.set.NewCounter("nauthd_policy_bandwidth_limited_total"),
		ruleMatches:      make(map[string]*vmetrics.Counter, compiled.RuleCount()),
	}
	for _, rule := range compiled.Rules() {
		action := policyRuleAction(rule)
		if action == "" {
			continue
		}
		tag := fmt.Sprintf(
			`{rule="%s",action="%s"}`,
			escapeLabelValue(rule.Name),
			action,
		)
		m.ruleMatches[rule.Name] = r.set.NewCounter("nauthd_policy_rule_matches_total" + tag)
	}
	ruleCount := compiled.RuleCount()
	macroCount := compiled.MacroCount()
	r.set.NewGauge("nauthd_policy_rules", func() float64 {
		return float64(ruleCount)
	})
	r.set.NewGauge("nauthd_policy_filter_macros", func() float64 {
		return float64(macroCount)
	})
	return m
}

func policyRuleAction(rule policy.Rule) string {
	switch {
	case rule.Allow != nil:
		return string(policy.ActionAllow)
	case rule.Deny != nil:
		return string(policy.ActionDeny)
	case rule.Goto != nil:
		return string(policy.ActionGoto)
	default:
		return ""
	}
}

// ObservePolicyEvaluation records one actual Policy evaluation.
func (m *PolicyMetrics) ObservePolicyEvaluation(ev policy.Evaluation, duration time.Duration) {
	if m == nil {
		return
	}
	switch ev.Outcome {
	case policy.OutcomeAllow:
		m.allow.Inc()
	case policy.OutcomeDeny:
		m.deny.Inc()
	case policy.OutcomeDefaultAllow:
		m.defaultAllow.Inc()
	}
	m.duration.Update(duration.Seconds())
	if ev.Decision.Allowed && ev.Decision.BandwidthLimit > 0 {
		m.bandwidthLimited.Inc()
	}
	for _, match := range ev.Matches {
		if counter := m.ruleMatches[match.Rule]; counter != nil {
			counter.Inc()
		}
	}
}
