package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/pflag"

	"github.com/ht4w5/nauthd/internal/app"
	"github.com/ht4w5/nauthd/internal/identity"
)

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
	var (
		configPath  string
		listen      string
		logLevel    string
		logFormat   string
		dryRun      bool
		testSources bool
		version     bool
	)
	fs.StringVarP(&configPath, "config", "c", "./config.yaml", "path to YAML config file")
	fs.StringVar(&listen, "listen", "", "override server.listen from config (host:port or unix:/path)")
	fs.StringVar(&logLevel, "log-level", "info", "zerolog level: debug|info|warn|error")
	fs.StringVar(&logFormat, "log-format", "json", "json|console")
	fs.BoolVarP(&dryRun, "dry-run", "d", false, "load and validate config, then exit (no server, no fetch)")
	fs.BoolVarP(&testSources, "test-sources", "t", false, "fetch and parse all configured sources once, print counts, exit nonzero on error")
	fs.BoolVar(&version, "version", false, "print identity summary and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}
	if version {
		fmt.Fprintln(stdout, identity.Summary())
		return 0
	}
	if logFormat != "json" && logFormat != "console" {
		fmt.Fprintf(stderr, "invalid --log-format %q: must be json or console\n", logFormat)
		return 2
	}
	logLevelSet := fs.Changed("log-level")
	if logLevelSet && !validLogLevel(logLevel) {
		fmt.Fprintf(stderr, "invalid --log-level %q: must be debug, info, warn, or error\n", logLevel)
		return 2
	}
	if fs.Changed("listen") && listen == "" {
		fmt.Fprintln(stderr, "--listen must not be empty")
		return 2
	}
	return app.Run(ctx, app.Options{
		ConfigPath:  configPath,
		Listen:      listen,
		LogLevel:    logLevel,
		LogLevelSet: logLevelSet,
		LogFormat:   logFormat,
		DryRun:      dryRun,
		TestSources: testSources,
	}, stdout, stderr)
}

func validLogLevel(level string) bool {
	switch level {
	case "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}
