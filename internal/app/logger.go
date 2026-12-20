package app

import (
	"fmt"
	"io"
	"os"

	"github.com/rs/zerolog"

	"github.com/ht4w5/nauthd/internal/infra/config"
)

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
