package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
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
				"host:port or unix:/path",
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
	t.Run("empty listen override", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--listen", ""}, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected nonzero exit")
		}
		if !strings.Contains(stderr.String(), "--listen") {
			t.Fatalf("stderr = %q, want mention of --listen", stderr.String())
		}
	})
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "missing default config", args: nil},
		{name: "dry-run missing default config", args: []string{"--dry-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldDir, err := os.Getwd()
			if err != nil {
				t.Fatalf("getwd: %v", err)
			}
			if err := os.Chdir(t.TempDir()); err != nil {
				t.Fatalf("chdir: %v", err)
			}
			defer os.Chdir(oldDir)
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, &stdout, &stderr)
			if code == 0 {
				t.Fatal("expected nonzero exit for missing ./config.yaml")
			}
			if !strings.Contains(stderr.String(), "config.yaml") {
				t.Fatalf("stderr = %q, want mention of default config.yaml", stderr.String())
			}
		})
	}
}

func TestCLIDryRunRejectsMalformedServerListen(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
server:
  listen: "127.0.0.1:notaport"
log:
  level: error
  output: stderr
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--dry-run", "--config", cfgPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("expected nonzero exit for malformed server.listen")
	}
	errOut := stderr.String()
	for _, want := range []string{"server.listen", "port", "must be numeric"} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("stderr = %q, missing %q", errOut, want)
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
}

func TestCLIDryRunShortFlagAndTestSourcesDefaultConfig(t *testing.T) {
	t.Run("short dry-run flag accepts valid config", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(cfgPath, []byte(`
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"-d", "-c", cfgPath}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%q", code, stderr.String())
		}
	})

	t.Run("test-sources default config path delegates to app", func(t *testing.T) {
		oldDir, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		dir := t.TempDir()
		if err := os.Chdir(dir); err != nil {
			t.Fatalf("chdir: %v", err)
		}
		defer os.Chdir(oldDir)
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`), 0o600); err != nil {
			t.Fatalf("write default config: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--test-sources"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "source static-block: rules=1 skipped=0") {
			t.Fatalf("stdout = %q, want default config source result", stdout.String())
		}
	})
}
