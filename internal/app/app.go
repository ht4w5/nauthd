// Package app owns nauthd's daemon composition and runtime lifecycle.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"time"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/infra/config"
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
	srv := newServer(handler)
	if err := serve(ctx, ln, srv, logger); err != nil {
		logger.Error().Err(err).Msg("server failed")
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	return 0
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
