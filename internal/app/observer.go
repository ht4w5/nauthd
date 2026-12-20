package app

import (
	"net/url"
	"regexp"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/app/refresh"
)

var urlPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// logObserver adapts Refresh and HTTP Source observations to zerolog events.
type logObserver struct {
	logger zerolog.Logger
}

func newLogObserver(logger zerolog.Logger) refresh.Observer {
	return logObserver{logger: logger}
}

func (o logObserver) RefreshStarted(refresh.RefreshStarted) {
	o.logger.Debug().Msg("refresh started")
}

func (o logObserver) RefreshSucceeded(ev refresh.RefreshSucceeded) {
	o.logger.Info().
		Dur("duration", ev.Duration).
		Int("rules", ev.Rules).
		Int("sources", ev.Sources).
		Msg("ruleset refreshed")
}

func (o logObserver) RefreshFailed(ev refresh.RefreshFailed) {
	event := o.logger.Error().
		Dur("duration", ev.Duration)
	if ev.Source != "" {
		event = event.Str("source", ev.Source)
	}
	event.Str("error", sanitizeError(ev.Err)).
		Msg("refresh failed; keeping previous ruleset")
}

func (o logObserver) SourceLoaded(refresh.SourceLoaded) {}

func (o logObserver) SourceWarning(ev refresh.SourceWarning) {
	o.logger.Warn().Str("source", ev.Source).Msg(ev.Warning)
}

func (o logObserver) SourceRulesSkipped(ev refresh.SourceRulesSkipped) {
	o.logger.Warn().
		Str("source", ev.Source).
		Int("skipped", ev.Skipped).
		Int("rules", ev.Rules).
		Msg("skipped malformed source rules")
}

func (o logObserver) SourceFetchAttempt(ev refresh.SourceFetchAttempt) {
	event := o.logger.Debug().
		Str("source", ev.Source).
		Int("attempt", ev.Attempt).
		Int("max_attempts", ev.MaxAttempts).
		Dur("duration", ev.Duration)
	if ev.StatusCode > 0 {
		event = event.Int("status", ev.StatusCode)
	}
	if ev.Err != nil {
		event = event.Str("error", sanitizeError(ev.Err))
	}
	event.Msg("source fetch attempt")
}

func (o logObserver) SourceFetchRetry(ev refresh.SourceFetchRetry) {
	event := o.logger.Warn().
		Str("source", ev.Source).
		Int("attempt", ev.Attempt).
		Int("max_attempts", ev.MaxAttempts).
		Dur("backoff", ev.Backoff)
	if ev.StatusCode > 0 {
		event = event.Int("status", ev.StatusCode)
	}
	if ev.Err != nil {
		event = event.Str("error", sanitizeError(ev.Err))
	}
	event.Msg("source fetch retry scheduled")
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	return sanitizeURLs(err.Error())
}

func sanitizeURLs(text string) string {
	return urlPattern.ReplaceAllStringFunc(text, func(raw string) string {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return "[redacted-url]"
		}
		return parsed.Scheme + "://" + parsed.Host
	})
}
