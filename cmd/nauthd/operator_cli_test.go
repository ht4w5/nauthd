package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestDryRunValidConfigDoesNotFetchOrServe(t *testing.T) {
	var hits atomic.Int32
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.1","reasons":["blocked"]}]}`)
	}))
	t.Cleanup(source.Close)

	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 10ms
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "198.51.100.0/24"
        reason: "inline-block"
  - name: remote-simple
    type: http
    format: simple
    url: %q
  - name: remote-bandage
    type: http
    format: bandage-v0
    url: %q
`, source.URL, source.URL))

	code, stdout, stderr := runCLI(t, "--config", cfgPath, "--dry-run")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("source hits = %d, want 0 during dry-run", got)
	}
}

func TestDryRunShortFlagAndMissingDefaultConfig(t *testing.T) {
	t.Run("short flag accepts valid config", func(t *testing.T) {
		cfgPath := writeConfig(t, `
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`)
		code, _, stderr := runCLI(t, "-d", "-c", cfgPath)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%q", code, stderr)
		}
	})

	t.Run("missing default config exits nonzero", func(t *testing.T) {
		oldDir, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		if err := os.Chdir(t.TempDir()); err != nil {
			t.Fatalf("chdir: %v", err)
		}
		defer os.Chdir(oldDir)
		code, _, stderr := runCLI(t, "--dry-run")
		if code == 0 {
			t.Fatal("expected nonzero exit for missing ./config.yaml")
		}
		if !strings.Contains(stderr, "config.yaml") {
			t.Fatalf("stderr = %q, want mention of config.yaml", stderr)
		}
	})
}

func TestDryRunRejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{name: "unknown key", yaml: "sources:\n  - name: s\n    type: inline\n    entries:\n      - cidr: \"203.0.113.0/24\"\nbogus: true\n"},
		{name: "no sources", yaml: "server:\n  listen: \"127.0.0.1:0\"\n"},
		{name: "invalid regex fallback", yaml: `
sources:
  - name: bad-name
    type: inline
    reason_regex: "^[a-z]+$"
    entries:
      - cidr: "203.0.113.0/24"
        reason: "blocked"
`},
		{name: "unknown source type", yaml: `
sources:
  - name: s
    type: bogus
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfgPath := writeConfig(t, tt.yaml)
			code, _, stderr := runCLI(t, "--config", cfgPath, "--dry-run")
			if code == 0 {
				t.Fatal("expected nonzero exit")
			}
			if stderr == "" {
				t.Fatal("expected error output on stderr")
			}
		})
	}
}

func TestTestSourcesReportsCounts(t *testing.T) {
	simplePayload := `{
	  "findings": [
	    {"target": "203.0.113.1", "reasons": ["one"]},
	    {"target": "203.0.113.2", "reasons": ["two"]},
	    {"target": "not-an-ip", "reasons": ["skipped"]}
	  ],
	  "findings_ua": [
	    {"target": "BadBot/1.0", "reasons": ["ua"]}
	  ]
	}`
	bandagePayload := `{
	  "version": 0,
	  "reports": [
	    {"target": "198.51.100.1", "reason": "reject-one", "penalty": {"action": "reject"}},
	    {"target": "198.51.100.2", "reason": "drop-one", "penalty": {"action": "drop"}},
	    {"target": "bad-target", "reason": "skipped", "penalty": {"action": "reject"}}
	  ]
	}`
	simpleSource := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, simplePayload)
	}))
	t.Cleanup(simpleSource.Close)
	bandageSource := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.WriteString(w, bandagePayload)
	}))
	t.Cleanup(bandageSource.Close)

	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    retries: 0
sources:
  - name: inline-block
    type: inline
    entries:
      - cidr: "192.0.2.1/32"
        reason: "inline-one"
      - user_agent: "InlineBot/1.0"
        reason: "inline-two"
  - name: remote-simple
    type: http
    format: simple
    url: %q
    reason_regex: "^[a-z0-9.-]+$"
    reason_fallback: "fallback"
  - name: remote-bandage
    type: http
    format: bandage-v0
    url: %q
`, simpleSource.URL, bandageSource.URL))

	code, stdout, stderr := runCLI(t, "--test-sources", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{
		"source inline-block: rules=2 skipped=0",
		"source remote-simple: rules=3 skipped=1",
		"source remote-bandage: rules=1 skipped=1",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout = %q, missing %q", stdout, want)
		}
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want empty on success", stderr)
	}
}

func TestTestSourcesFailsOnSourceErrorAndContinues(t *testing.T) {
	t.Run("http error and later source still tested", func(t *testing.T) {
		badSource := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			w.WriteHeader(stdhttp.StatusInternalServerError)
		}))
		t.Cleanup(badSource.Close)
		goodSource := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.1","reasons":["ok"]}]}`)
		}))
		t.Cleanup(goodSource.Close)

		cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    retries: 0
sources:
  - name: broken-source
    type: http
    format: simple
    url: %q
  - name: good-source
    type: http
    format: simple
    url: %q
`, badSource.URL, goodSource.URL))

		code, stdout, stderr := runCLI(t, "-t", "-c", cfgPath)
		if code == 0 {
			t.Fatal("expected nonzero exit")
		}
		if !strings.Contains(stdout, "source broken-source:") || !strings.Contains(stdout, "error=") {
			t.Fatalf("stdout = %q, want broken source with error", stdout)
		}
		if !strings.Contains(stdout, "source good-source: rules=1 skipped=0") {
			t.Fatalf("stdout = %q, want later source still tested", stdout)
		}
		if stderr == "" {
			t.Fatal("expected error on stderr")
		}
	})

	t.Run("all-skipped source fails with skipped count", func(t *testing.T) {
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, `{"findings":[{"target":"not-an-ip"},{"reasons":["missing"]}]}`)
		}))
		t.Cleanup(source.Close)

		cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    retries: 0
sources:
  - name: all-skipped
    type: http
    format: simple
    url: %q
`, source.URL))

		code, stdout, stderr := runCLI(t, "--test-sources", "--config", cfgPath)
		if code == 0 {
			t.Fatal("expected nonzero exit for all-skipped source")
		}
		if !strings.Contains(stdout, "source all-skipped: rules=0 skipped=2 error=") {
			t.Fatalf("stdout = %q, want skipped count and error", stdout)
		}
		if !strings.Contains(stdout, "malformed and skipped") && !strings.Contains(stderr, "malformed and skipped") {
			t.Fatalf("output missing all-skipped error; stdout=%q stderr=%q", stdout, stderr)
		}
	})
}

func TestTestSourcesUsesFetchPipelineRetriesAndTLS(t *testing.T) {
	var attempts atomic.Int32
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(stdhttp.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"findings":[{"target":"203.0.113.5","reasons":["recovered"]}]}`)
	}))
	t.Cleanup(source.Close)

	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 1
sources:
  - name: retry-source
    type: http
    format: simple
    url: %q
`, source.URL))

	code, stdout, stderr := runCLI(t, "--test-sources", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "source retry-source: rules=1 skipped=0") {
		t.Fatalf("stdout = %q, want retry source success", stdout)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}

	t.Run("tls source", func(t *testing.T) {
		pki := newTestPKI(t)
		caPath := writeTempFile(t, "ca.pem", pki.caPEM)
		tlsSource := startTLSSourceServer(t, pki, 0, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, `{"version":0,"reports":[{"target":"203.0.113.6","reason":"tls-ok","penalty":{"action":"reject"}}]}`)
		}))
		cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: 1h
  http:
    timeout: 2s
    retries: 0
sources:
  - name: tls-source
    type: http
    format: bandage-v0
    url: %q
    tls:
      ca_cert: %q
`, tlsSource.URL, caPath))
		code, stdout, stderr := runCLI(t, "--test-sources", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "source tls-source: rules=1 skipped=0") {
			t.Fatalf("stdout = %q, want tls source success", stdout)
		}
	})
}

func TestTestSourcesDefaultConfigPath(t *testing.T) {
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
	code, stdout, stderr := runCLI(t, "--test-sources")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "source static-block: rules=1 skipped=0") {
		t.Fatalf("stdout = %q, want default config source result", stdout)
	}
}
