package app

import (
	"context"
	"fmt"
	stdhttp "net/http"
	"net/netip"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/app/authorize"
	"github.com/ht4w5/nauthd/internal/app/refresh"
	"github.com/ht4w5/nauthd/internal/app/store"
	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/identity"
	"github.com/ht4w5/nauthd/internal/infra/aclsource"
	"github.com/ht4w5/nauthd/internal/infra/config"
	infrahttp "github.com/ht4w5/nauthd/internal/infra/http"
	"github.com/ht4w5/nauthd/internal/infra/metrics"
)

func newHandlerContext(ctx context.Context, cfg *config.Config, logger zerolog.Logger) (stdhttp.Handler, error) {
	handler, _, err := newHandlerWithStoreAndRegistry(ctx, cfg, logger, metrics.NewRegistry())
	return handler, err
}

func newHandlerContextWithRegistry(ctx context.Context, cfg *config.Config, logger zerolog.Logger, registry *metrics.Registry) (stdhttp.Handler, error) {
	handler, _, err := newHandlerWithStoreAndRegistry(ctx, cfg, logger, registry)
	return handler, err
}

func newHandlerWithStore(ctx context.Context, cfg *config.Config, logger zerolog.Logger) (stdhttp.Handler, *store.Store, error) {
	return newHandlerWithStoreAndRegistry(ctx, cfg, logger, metrics.NewRegistry())
}

func newHandlerWithStoreAndRegistry(ctx context.Context, cfg *config.Config, logger zerolog.Logger, registry *metrics.Registry) (stdhttp.Handler, *store.Store, error) {
	observer := newFanoutObserver(newLogObserver(logger))
	sources, initialRules, err := buildSources(cfg, logger, observer)
	if err != nil {
		return nil, nil, err
	}
	whitelist := make([]netip.Prefix, 0, len(cfg.Whitelist.CIDRs))
	for i, raw := range cfg.Whitelist.CIDRs {
		prefix, err := acl.ParsePrefix(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("whitelist.cidrs[%d]: %w", i, err)
		}
		whitelist = append(whitelist, prefix)
	}
	ruleset := acl.NewRuleset(initialRules, whitelist, cfg.Server.MaxRejectReasonBytes)
	st := store.New(ruleset)
	observer.add(newRefreshMetricsObserver(registry, configuredHTTPSources(cfg), func() *acl.Ruleset {
		return st.Load()
	}))
	authz := authorize.New(st)
	handler := infrahttp.NewHandler(authz, newAuthObserver(registry, logger))
	refreshSvc := refresh.New(st, refresh.Config{
		Sources:              sources,
		Whitelist:            whitelist,
		MaxRejectReasonBytes: cfg.Server.MaxRejectReasonBytes,
		Interval:             cfg.Refresh.Interval,
		Observer:             observer,
	})
	go refreshSvc.Run(ctx)
	logger.Debug().Int("rules", len(initialRules)).Msg("initialized ruleset")
	return handler, st, nil
}

func configuredHTTPSources(cfg *config.Config) []string {
	names := make([]string, 0)
	for i := range cfg.Sources {
		if cfg.Sources[i].Type == "http" {
			names = append(names, cfg.Sources[i].Name)
		}
	}
	return names
}

func buildSources(cfg *config.Config, logger zerolog.Logger, observer refresh.Observer) ([]refresh.Source, []acl.Rule, error) {
	sources := make([]refresh.Source, 0, len(cfg.Sources))
	initialRules := make([]acl.Rule, 0)
	for i := range cfg.Sources {
		src, rules, err := buildSource(cfg, &cfg.Sources[i], logger, observer)
		if err != nil {
			return nil, nil, err
		}
		initialRules = append(initialRules, rules...)
		sources = append(sources, src)
	}
	return sources, initialRules, nil
}

func newSource(cfg *config.Config, srcCfg *config.SourceConfig, observer refresh.Observer) (refresh.Source, error) {
	switch srcCfg.Type {
	case "inline":
		rules := make([]aclsource.InlineRule, 0, len(srcCfg.Entries))
		for _, rule := range srcCfg.Entries {
			rules = append(rules, aclsource.InlineRule{
				CIDR:      rule.CIDR,
				UserAgent: rule.UserAgent,
				Reason:    rule.Reason,
			})
		}
		src, err := aclsource.NewInlineSource(srcCfg.Name, srcCfg.ReasonRegex, srcCfg.ReasonFallback, rules)
		if err != nil {
			return nil, err
		}
		return src, nil
	case "http":
		userAgent := cfg.Refresh.HTTP.UserAgent
		if userAgent == "" {
			userAgent = identity.UserAgent()
		}
		var tlsCfg *aclsource.TLSConfig
		if srcCfg.TLS != nil {
			tlsCfg = &aclsource.TLSConfig{
				CACert: srcCfg.TLS.CACert,
				Cert:   srcCfg.TLS.Cert,
				Key:    srcCfg.TLS.Key,
			}
		}
		src, err := aclsource.NewHTTPSource(aclsource.HTTPSourceConfig{
			Name:           srcCfg.Name,
			URL:            srcCfg.URL,
			Format:         srcCfg.Format,
			Timeout:        cfg.EffectiveTimeout(srcCfg),
			Retries:        cfg.EffectiveRetries(srcCfg),
			MaxBytes:       cfg.EffectiveMaxBytes(srcCfg),
			UserAgent:      userAgent,
			ReasonRegex:    srcCfg.ReasonRegex,
			ReasonFallback: srcCfg.ReasonFallback,
			TLS:            tlsCfg,
			Observer:       observer,
		})
		if err != nil {
			return nil, err
		}
		return src, nil
	default:
		return nil, fmt.Errorf("source %q: unsupported type %q", srcCfg.Name, srcCfg.Type)
	}
}

func buildSource(cfg *config.Config, srcCfg *config.SourceConfig, logger zerolog.Logger, observer refresh.Observer) (refresh.Source, []acl.Rule, error) {
	src, err := newSource(cfg, srcCfg, observer)
	if err != nil {
		return nil, nil, err
	}
	if srcCfg.Type != "inline" {
		return src, nil, nil
	}
	result, err := src.Load(context.Background())
	if err != nil {
		return nil, nil, err
	}
	for _, warning := range result.Warnings {
		logger.Warn().Str("source", srcCfg.Name).Msg(warning)
	}
	return src, result.Rules, nil
}
