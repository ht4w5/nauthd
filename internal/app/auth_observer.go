package app

import (
	"github.com/rs/zerolog"

	infrahttp "github.com/ht4w5/nauthd/internal/infra/http"
	"github.com/ht4w5/nauthd/internal/infra/metrics"
)

// authObserver adapts transport auth observations to metrics and logs.
type authObserver struct {
	metrics *metrics.AuthMetrics
	logger  zerolog.Logger
}

func newAuthObserver(registry *metrics.Registry, logger zerolog.Logger) *authObserver {
	var authMetrics *metrics.AuthMetrics
	if registry != nil {
		authMetrics = registry.NewAuthMetrics()
	}
	return &authObserver{
		metrics: authMetrics,
		logger:  logger,
	}
}

func (o *authObserver) ObserveAuthRequest(observation infrahttp.RequestObservation) {
	if o == nil {
		return
	}
	switch observation.Outcome {
	case infrahttp.AuthOutcomeAllow:
		o.metrics.ObserveAllow(observation.Duration)
	case infrahttp.AuthOutcomeDeny:
		o.metrics.ObserveDeny(observation.Duration)
	case infrahttp.AuthOutcomeInvalidIdentity:
		o.metrics.ObserveInvalidIdentity(observation.Duration)
		o.logger.Warn().
			Str("category", string(observation.InvalidIdentityCategory)).
			Msg("invalid client identity")
	}
}
