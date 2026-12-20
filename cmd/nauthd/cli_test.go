package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ht4w5/nauthd/internal/identity"
)

func TestVersionFlagPrintsIdentitySummary(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, identity.Summary()) {
		t.Fatalf("version output = %q, want it to contain summary %q", out, identity.Summary())
	}
	for _, want := range []string{identity.Name(), identity.Version(), identity.Commit()} {
		if !strings.Contains(out, want) {
			t.Fatalf("version output = %q, missing %q", out, want)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestHelpFlagUsesPflagBuiltInHelp(t *testing.T) {
	for _, helpFlag := range []string{"--help", "-h"} {
		t.Run(helpFlag, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{helpFlag}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0; stderr=%q", code, stderr.String())
			}
			out := stdout.String()
			for _, want := range []string{
				"Usage of nauthd:",
				"-c, --config string",
				"--listen string",
				"--log-level string",
				"--log-format string",
				"--version",
				"path to YAML config file",
			} {
				if !strings.Contains(out, want) {
					t.Fatalf("help output missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestExampleConfigDryRunSucceeds(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--config", "../../config.example.yaml", "--dry-run"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("dry-run output stdout=%q stderr=%q, want empty", stdout.String(), stderr.String())
	}
}

func TestCLIInvalidFlagsAndMissingDefaultConfig(t *testing.T) {
	t.Run("invalid log format", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--log-format", "xml"}, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected nonzero exit")
		}
	})
	t.Run("invalid log level", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--log-level", "trace"}, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected nonzero exit")
		}
	})
	t.Run("missing default config", func(t *testing.T) {
		oldDir, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		if err := os.Chdir(t.TempDir()); err != nil {
			t.Fatalf("chdir: %v", err)
		}
		defer os.Chdir(oldDir)
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), nil, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected nonzero exit for missing ./config.yaml")
		}
		if !strings.Contains(stderr.String(), "config.yaml") {
			t.Fatalf("stderr = %q, want mention of default config.yaml", stderr.String())
		}
	})
}
