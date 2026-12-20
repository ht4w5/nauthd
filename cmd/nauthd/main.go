package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/ht4w5/nauthd/internal/app/authorize"
	"github.com/ht4w5/nauthd/internal/app/refresh"
	"github.com/ht4w5/nauthd/internal/app/store"
	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/identity"
	"github.com/ht4w5/nauthd/internal/infra/aclsource"
	"github.com/ht4w5/nauthd/internal/infra/config"
	infrahttp "github.com/ht4w5/nauthd/internal/infra/http"
)

type options struct {
	configPath  string
	listen      string
	logLevel    string
	logFormat   string
	dryRun      bool
	testSources bool
	version     bool
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if code := run(ctx, os.Args[1:], os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := pflag.NewFlagSet("nauthd", pflag.ContinueOnError)
	fs.SetOutput(stdout)
	var opts options
	fs.StringVarP(&opts.configPath, "config", "c", "./config.yaml", "path to YAML config file")
	fs.StringVar(&opts.listen, "listen", "", "override server.listen from config")
	fs.StringVar(&opts.logLevel, "log-level", "info", "zerolog level: debug|info|warn|error")
	fs.StringVar(&opts.logFormat, "log-format", "json", "json|console")
	fs.BoolVarP(&opts.dryRun, "dry-run", "d", false, "load and validate config, then exit (no server, no fetch)")
	fs.BoolVarP(&opts.testSources, "test-sources", "t", false, "fetch and parse all configured sources once, print counts, exit nonzero on error")
	fs.BoolVar(&opts.version, "version", false, "print identity summary and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}
	if opts.version {
		fmt.Fprintln(stdout, identity.Summary())
		return 0
	}
	if opts.logFormat != "json" && opts.logFormat != "console" {
		fmt.Fprintf(stderr, "invalid --log-format %q: must be json or console\n", opts.logFormat)
		return 2
	}
	levelOverride := ""
	if fs.Changed("log-level") {
		if !validLogLevel(opts.logLevel) {
			fmt.Fprintf(stderr, "invalid --log-level %q: must be debug, info, warn, or error\n", opts.logLevel)
			return 2
		}
		levelOverride = opts.logLevel
	}

	cfg, err := config.Load(opts.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if fs.Changed("listen") {
		if opts.listen == "" {
			fmt.Fprintln(stderr, "--listen must not be empty")
			return 2
		}
		cfg.Server.Listen = opts.listen
	}
	if opts.dryRun {
		return 0
	}

	logger, closer, err := newLogger(cfg.Log, levelOverride, opts.logFormat)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer closer.Close()

	if opts.testSources {
		return runTestSources(ctx, cfg, logger, stdout, stderr)
	}

	handler, err := newHandlerContext(ctx, cfg, logger)
	if err != nil {
		logger.Error().Err(err).Msg("initialize handler failed")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}

	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		logger.Error().Err(err).Msg("listen failed")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	logger.Info().Str("listen", ln.Addr().String()).Msg("starting nauthd")
	srv := &stdhttp.Server{Handler: handler}
	if err := serve(ctx, ln, srv, logger); err != nil {
		logger.Error().Err(err).Msg("server failed")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	return 0
}

func validLogLevel(level string) bool {
	switch level {
	case "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func newLogger(cfg config.LogConfig, levelOverride, format string) (zerolog.Logger, io.Closer, error) {
	levelStr := cfg.Level
	if levelOverride != "" {
		levelStr = levelOverride
	}
	if !validLogLevel(levelStr) {
		return zerolog.Logger{}, nil, fmt.Errorf("invalid log level %q", levelStr)
	}
	var out io.Writer
	closer := io.Closer(nopCloser{})
	switch cfg.Output {
	case "stderr":
		out = os.Stderr
	case "stdout":
		out = os.Stdout
	default:
		f, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return zerolog.Logger{}, nil, fmt.Errorf("open log output %q: %w", cfg.Output, err)
		}
		out = f
		closer = f
	}
	switch format {
	case "json":
	case "console":
		out = zerolog.ConsoleWriter{Out: out}
	default:
		closer.Close()
		return zerolog.Logger{}, nil, fmt.Errorf("invalid log format %q", format)
	}
	level, err := zerolog.ParseLevel(levelStr)
	if err != nil {
		closer.Close()
		return zerolog.Logger{}, nil, fmt.Errorf("invalid log level %q: %w", levelStr, err)
	}
	logger := zerolog.New(out).Level(level).With().Timestamp().Logger()
	return logger, closer, nil
}

func newHandler(cfg *config.Config, logger zerolog.Logger) (stdhttp.Handler, error) {
	return newHandlerContext(context.Background(), cfg, logger)
}

func newHandlerContext(ctx context.Context, cfg *config.Config, logger zerolog.Logger) (stdhttp.Handler, error) {
	sources, initialRules, err := buildSources(cfg, logger)
	if err != nil {
		return nil, err
	}
	whitelist := make([]netip.Prefix, 0, len(cfg.Whitelist.CIDRs))
	for i, raw := range cfg.Whitelist.CIDRs {
		prefix, err := acl.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("whitelist.cidrs[%d]: %w", i, err)
		}
		whitelist = append(whitelist, prefix)
	}
	ruleset := acl.NewRuleset(initialRules, whitelist, cfg.Server.MaxRejectReasonBytes)
	st := store.New(ruleset)
	authz := authorize.New(st)
	handler := infrahttp.NewHandler(authz)
	refreshSvc := refresh.New(st, refresh.Config{
		Sources:              sources,
		Whitelist:            whitelist,
		MaxRejectReasonBytes: cfg.Server.MaxRejectReasonBytes,
		Interval:             cfg.Refresh.Interval,
		Logger:               logger,
	})
	go refreshSvc.Run(ctx)
	logger.Debug().Int("rules", len(initialRules)).Msg("initialized ruleset")
	return h2c.NewHandler(handler, &http2.Server{}), nil
}

func buildSources(cfg *config.Config, logger zerolog.Logger) ([]refresh.Source, []acl.Rule, error) {
	sources := make([]refresh.Source, 0, len(cfg.Sources))
	initialRules := make([]acl.Rule, 0)
	for i := range cfg.Sources {
		src, rules, err := buildSource(cfg, &cfg.Sources[i], logger)
		if err != nil {
			return nil, nil, err
		}
		initialRules = append(initialRules, rules...)
		sources = append(sources, src)
	}
	return sources, initialRules, nil
}

func newSource(cfg *config.Config, srcCfg *config.SourceConfig) (refresh.Source, error) {
	switch srcCfg.Type {
	case "inline":
		entries := make([]aclsource.InlineEntry, 0, len(srcCfg.Entries))
		for _, entry := range srcCfg.Entries {
			entries = append(entries, aclsource.InlineEntry{
				CIDR:      entry.CIDR,
				UserAgent: entry.UserAgent,
				Reason:    entry.Reason,
			})
		}
		src, err := aclsource.NewInlineSource(srcCfg.Name, srcCfg.ReasonRegex, srcCfg.ReasonFallback, entries)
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
		})
		if err != nil {
			return nil, err
		}
		return src, nil
	default:
		return nil, fmt.Errorf("source %q: unsupported type %q", srcCfg.Name, srcCfg.Type)
	}
}

func buildSource(cfg *config.Config, srcCfg *config.SourceConfig, logger zerolog.Logger) (refresh.Source, []acl.Rule, error) {
	src, err := newSource(cfg, srcCfg)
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

func runTestSources(ctx context.Context, cfg *config.Config, logger zerolog.Logger, stdout, stderr io.Writer) int {
	failed := false
	for i := range cfg.Sources {
		srcCfg := &cfg.Sources[i]
		src, err := newSource(cfg, srcCfg)
		if err != nil {
			failed = true
			fmt.Fprintf(stdout, "source %s: rules=0 skipped=0 error=%v\n", srcCfg.Name, err)
			fmt.Fprintf(stderr, "source %s: %v\n", srcCfg.Name, err)
			continue
		}
		result, err := src.Load(ctx)
		for _, warning := range result.Warnings {
			logger.Warn().Str("source", src.Name()).Msg(warning)
		}
		if err != nil {
			failed = true
			fmt.Fprintf(stdout, "source %s: rules=%d skipped=%d error=%v\n", src.Name(), len(result.Rules), result.Skipped, err)
			fmt.Fprintf(stderr, "source %s: %v\n", src.Name(), err)
			continue
		}
		fmt.Fprintf(stdout, "source %s: rules=%d skipped=%d\n", src.Name(), len(result.Rules), result.Skipped)
	}
	if failed {
		return 1
	}
	return 0
}

func serve(ctx context.Context, ln net.Listener, srv *stdhttp.Server, logger zerolog.Logger) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, stdhttp.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		logger.Info().Msg("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error().Err(err).Msg("graceful shutdown failed")
			_ = srv.Close()
			<-errCh
			return err
		}
		err := <-errCh
		if err != nil && !errors.Is(err, stdhttp.ErrServerClosed) {
			return err
		}
		return nil
	}
}
