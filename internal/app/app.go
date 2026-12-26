// Package app owns nauthd's daemon composition and runtime lifecycle.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/infra/admin"
	"github.com/ht4w5/nauthd/internal/infra/config"
	"github.com/ht4w5/nauthd/internal/infra/listen"
	"github.com/ht4w5/nauthd/internal/infra/metrics"
)

type Options struct {
	ConfigPath  string
	Listen      string
	LogLevel    string
	LogLevelSet bool
	LogFormat   string
	DryRun      bool
	TestSources bool
}

// Run composes and runs nauthd according to opts, returning a process exit code.
func Run(ctx context.Context, opts Options, stdout, stderr io.Writer) int {
	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if opts.Listen != "" {
		cfg.Server.Listen = opts.Listen
	}
	if opts.DryRun {
		return 0
	}

	levelOverride := ""
	if opts.LogLevelSet {
		levelOverride = opts.LogLevel
	}
	logger, closer, err := newLogger(cfg.Log, levelOverride, opts.LogFormat)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer closer.Close()

	if opts.TestSources {
		return runTestSources(ctx, cfg, logger, stdout, stderr)
	}

	metricsRegistry := metrics.NewRegistry()
	handler, rulesetStore, err := newHandlerWithStoreAndRegistry(ctx, cfg, logger, metricsRegistry)
	if err != nil {
		logger.Error().Err(err).Msg("initialize handler failed")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}

	socketMode, err := cfg.EffectiveServerSocketMode()
	if err != nil {
		logger.Error().Err(err).Msg("server socket mode invalid")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	adminSocketMode, err := cfg.EffectiveAdminSocketMode()
	if err != nil {
		logger.Error().Err(err).Msg("admin socket mode invalid")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	ln, err := listen.New(cfg.Server.Listen, socketMode)
	if err != nil {
		logger.Error().Err(err).Msg("listen failed")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	var adminLn net.Listener
	var adminCtx context.Context
	var adminCancel context.CancelFunc
	var adminDone chan struct{}
	if strings.TrimSpace(cfg.Admin.Listen) != "" {
		adminLn, err = listen.New(cfg.Admin.Listen, adminSocketMode)
		if err != nil {
			logger.Error().Err(err).Str("listen", cfg.Admin.Listen).Msg("admin listen failed")
		} else {
			adminSrv := &stdhttp.Server{Handler: admin.NewHandler(metricsRegistry, rulesetStore, cfg.CompiledPolicy())}
			adminCtx, adminCancel = context.WithCancel(ctx)
			adminDone = make(chan struct{})
			go func() {
				defer close(adminDone)
				serveAdmin(adminCtx, adminLn, adminSrv, logger)
			}()
		}
	}
	startup := logger.Info().
		Str("listen", ln.Addr().String()).
		Dur("refresh_interval", cfg.Refresh.Interval).
		Int("sources", len(cfg.Sources)).
		Int("whitelist_entries", len(cfg.Whitelist.CIDRs)).
		Int("max_reject_reason_bytes", cfg.Server.MaxRejectReasonBytes).
		Int("policy_rules", cfg.CompiledPolicy().PolicyRuleCount())
	if listen.IsUnix(cfg.Server.Listen) {
		startup = startup.Str("socket_mode", fmt.Sprintf("%04o", socketMode))
	}
	if adminLn != nil {
		startup = startup.Str("admin.listen", adminLn.Addr().String())
	} else if strings.TrimSpace(cfg.Admin.Listen) != "" {
		startup = startup.Str("admin.listen", cfg.Admin.Listen)
	}
	if listen.IsUnix(cfg.Admin.Listen) {
		startup = startup.Str("admin.socket_mode", fmt.Sprintf("%04o", adminSocketMode))
	}
	startup.Msg("starting nauthd")
	srv := newServer(handler)
	serveErr := serve(ctx, ln, srv, logger)
	if adminCancel != nil {
		adminCancel()
		<-adminDone
	}
	if serveErr != nil {
		logger.Error().Err(serveErr).Msg("server failed")
		fmt.Fprintf(stderr, "%v\n", serveErr)
		return 1
	}
	return 0
}

func runTestSources(ctx context.Context, cfg *config.Config, logger zerolog.Logger, stdout, stderr io.Writer) int {
	observer := newLogObserver(logger)
	failed := false
	for i := range cfg.Sources {
		srcCfg := &cfg.Sources[i]
		src, err := newSource(cfg, srcCfg, observer)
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

func newServer(handler stdhttp.Handler) *stdhttp.Server {
	protocols := new(stdhttp.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	return &stdhttp.Server{
		Handler:   handler,
		Protocols: protocols,
	}
}

func serveAdmin(ctx context.Context, ln net.Listener, srv *stdhttp.Server, logger zerolog.Logger) {
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, stdhttp.ErrServerClosed) {
			logger.Error().Err(err).Msg("admin server failed")
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error().Err(err).Msg("admin graceful shutdown failed")
			_ = srv.Close()
		}
		if err := <-errCh; err != nil && !errors.Is(err, stdhttp.ErrServerClosed) {
			logger.Error().Err(err).Msg("admin server failed")
		}
	}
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
