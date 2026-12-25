package config

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/identity"
)

const minimalValidConfig = `
server:
  listen: "127.0.0.1:8080"
log:
  level: debug
  output: stdout
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`

func decode(t *testing.T, contents string) (*Config, error) {
	t.Helper()
	return Decode(strings.NewReader(contents))
}

func mustDecode(t *testing.T, contents string) *Config {
	t.Helper()
	cfg, err := decode(t, contents)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	return cfg
}

func TestDecodeDefaults(t *testing.T) {
	cfg := mustDecode(t, `
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
`)
	if cfg.Server.Listen != "0.0.0.0:8080" {
		t.Fatalf("server.listen = %q, want default 0.0.0.0:8080", cfg.Server.Listen)
	}
	if cfg.Server.MaxRejectReasonBytes != 2048 {
		t.Fatalf("server.max_reject_reason_bytes = %d, want 2048", cfg.Server.MaxRejectReasonBytes)
	}
	if cfg.Log.Level != "info" || cfg.Log.Output != "stderr" {
		t.Fatalf("log = %+v, want info/stderr", cfg.Log)
	}
	if cfg.Refresh.Interval != 60*time.Second {
		t.Fatalf("refresh.interval = %v, want 60s", cfg.Refresh.Interval)
	}
	if cfg.Refresh.HTTP.Timeout != 10*time.Second {
		t.Fatalf("refresh.http.timeout = %v, want 10s", cfg.Refresh.HTTP.Timeout)
	}
	if cfg.Refresh.HTTP.Retries != 2 {
		t.Fatalf("refresh.http.retries = %d, want 2", cfg.Refresh.HTTP.Retries)
	}
	if cfg.Refresh.HTTP.MaxBytes != 8*1024*1024 {
		t.Fatalf("refresh.http.max_bytes = %d, want 8 MiB", cfg.Refresh.HTTP.MaxBytes)
	}
	if cfg.Refresh.HTTP.UserAgent != identity.UserAgent() {
		t.Fatalf("refresh.http.user_agent = %q, want identity.UserAgent() %q", cfg.Refresh.HTTP.UserAgent, identity.UserAgent())
	}
	if cfg.Admin.Listen != "" {
		t.Fatalf("admin.listen = %q, want disabled by default", cfg.Admin.Listen)
	}
}

func TestDecodeValidConfigAndDurationOverrides(t *testing.T) {
	cfg := mustDecode(t, `
server:
  listen: "127.0.0.1:9090"
  max_reject_reason_bytes: 512
log:
  level: warn
  output: /tmp/nauthd.log
refresh:
  interval: 5s
  http:
    timeout: 3s
    retries: 0
    max_bytes: 1024
    user_agent: "custom-agent"
whitelist:
  cidrs:
    - "10.0.0.0/8"
sources:
  - name: static-block
    type: inline
    reason_regex: "^[a-z-]+$"
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-block"
`)
	if cfg.Refresh.Interval != 5*time.Second || cfg.Refresh.HTTP.Timeout != 3*time.Second {
		t.Fatalf("durations not decoded: %+v", cfg.Refresh)
	}
	if cfg.Refresh.HTTP.Retries != 0 || cfg.Refresh.HTTP.MaxBytes != 1024 || cfg.Refresh.HTTP.UserAgent != "custom-agent" {
		t.Fatalf("refresh.http = %+v", cfg.Refresh.HTTP)
	}
	if cfg.Server.MaxRejectReasonBytes != 512 || cfg.Log.Output != "/tmp/nauthd.log" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if len(cfg.Whitelist.CIDRs) != 1 || cfg.Whitelist.CIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("cfg.Whitelist = %+v, want [10.0.0.0/8]", cfg.Whitelist)
	}
}

func TestDecodeAcceptsInlineUserAgentEntries(t *testing.T) {
	cfg, err := decode(t, `
whitelist:
  cidrs:
    - "10.0.0.0/8"
sources:
  - name: mixed-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
      - user_agent: "BadBot/1.0"
        reason: "static-ua-block"
`)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if len(cfg.Sources) != 1 || len(cfg.Sources[0].Entries) != 2 {
		t.Fatalf("cfg.Sources = %+v", cfg.Sources)
	}
	if cfg.Sources[0].Entries[1].UserAgent != "BadBot/1.0" {
		t.Fatalf("user_agent entry = %+v, want BadBot/1.0", cfg.Sources[0].Entries[1])
	}
}

func TestDecodeOptionalAdminListener(t *testing.T) {
	t.Run("non-blank listen is accepted", func(t *testing.T) {
		cfg := mustDecode(t, minimalValidConfig+"admin:\n  listen: \"127.0.0.1:9090\"\n")
		if cfg.Admin.Listen != "127.0.0.1:9090" {
			t.Fatalf("admin.listen = %q, want 127.0.0.1:9090", cfg.Admin.Listen)
		}
	})
	for _, tc := range []struct {
		name  string
		block string
	}{
		{name: "empty string", block: "admin:\n  listen: \"\"\n"},
		{name: "whitespace only", block: "admin:\n  listen: \"   \"\n"},
		{name: "empty block", block: "admin: {}\n"},
	} {
		t.Run(tc.name+" disables admin", func(t *testing.T) {
			cfg := mustDecode(t, minimalValidConfig+tc.block)
			if cfg.Admin.Listen != "" {
				t.Fatalf("admin.listen = %q, want empty/disabled", cfg.Admin.Listen)
			}
		})
	}
}

func TestDecodeListenValidation(t *testing.T) {
	sections := []struct {
		name       string
		withListen func(addr string) string
		listen     func(*Config) string
	}{
		{
			name: "server",
			withListen: func(addr string) string {
				return strings.Replace(minimalValidConfig, `listen: "127.0.0.1:8080"`, fmt.Sprintf("listen: %q", addr), 1)
			},
			listen: func(cfg *Config) string { return cfg.Server.Listen },
		},
		{
			name: "admin",
			withListen: func(addr string) string {
				return minimalValidConfig + fmt.Sprintf("admin:\n  listen: %q\n", addr)
			},
			listen: func(cfg *Config) string { return cfg.Admin.Listen },
		},
	}

	valid := []string{
		"127.0.0.1:9090",
		":9090",
		"localhost:9090",
		"[::1]:9090",
		"127.0.0.1:0",
		"0.0.0.0:65535",
		"unix:/run/nauthd/nauthd.sock",
		"unix:/tmp/a.sock",
	}
	invalid := []string{
		"not-an-address",
		"127.0.0.1:badport",
		"127.0.0.1:70000",
		"127.0.0.1:65536",
		"127.0.0.1:-1",
		"127.0.0.1:",
		":badport",
		"localhost:http",
		"127.0.0.1",
		"[::1]",
		"local host:9090",
		"127.0.0.1 :9090",
		"unix:",
		"unix:relative.sock",
		"unix:./nauthd.sock",
		"unix:/run/nauthd/nauthd sock.sock",
		"unix:/run/nauthd/nauthd\n.sock",
		"unix:/run/nauthd/nauthd\t.sock",
		"unix:/" + strings.Repeat("a", 107),
		"unix:/run/\x00nauthd.sock",
	}

	for _, section := range sections {
		t.Run(section.name, func(t *testing.T) {
			for _, addr := range valid {
				t.Run("accept "+addr, func(t *testing.T) {
					cfg := mustDecode(t, section.withListen(addr))
					if got := section.listen(cfg); got != addr {
						t.Fatalf("%s.listen = %q, want %q", section.name, got, addr)
					}
				})
			}
			for _, addr := range invalid {
				t.Run("reject "+addr, func(t *testing.T) {
					_, err := decode(t, section.withListen(addr))
					if err == nil {
						t.Fatalf("Decode() with %s.listen=%q returned nil error, want validation error", section.name, addr)
					}
					if !strings.Contains(err.Error(), section.name+".listen") {
						t.Fatalf("Decode() with %s.listen=%q error = %q, want it to name %s.listen", section.name, addr, err, section.name)
					}
				})
			}
		})
	}
}

func TestDecodeUnixListenPathLengthBoundary(t *testing.T) {
	const maxPathLen = 107
	atLimit := "/" + strings.Repeat("a", maxPathLen-1)
	overLimit := "/" + strings.Repeat("a", maxPathLen)
	t.Run("accepts 107-byte path", func(t *testing.T) {
		cfg := mustDecode(t, strings.Replace(minimalValidConfig, `listen: "127.0.0.1:8080"`, fmt.Sprintf("listen: %q", "unix:"+atLimit), 1))
		if cfg.Server.Listen != "unix:"+atLimit {
			t.Fatalf("server.listen = %q, want unix:%s", cfg.Server.Listen, atLimit)
		}
	})
	t.Run("rejects 108-byte path", func(t *testing.T) {
		_, err := decode(t, strings.Replace(minimalValidConfig, `listen: "127.0.0.1:8080"`, fmt.Sprintf("listen: %q", "unix:"+overLimit), 1))
		if err == nil {
			t.Fatal("expected validation error for over-length unix path")
		}
		for _, want := range []string{"server.listen", "107"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to mention %q", err, want)
			}
		}
	})
}

func TestEffectiveSocketModeRejectsInvalidMode(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{SocketMode: "bad"},
		Admin:  AdminConfig{SocketMode: "bad"},
	}
	if _, err := cfg.EffectiveServerSocketMode(); err == nil || !strings.Contains(err.Error(), "server.socket_mode") {
		t.Fatalf("EffectiveServerSocketMode() error = %v, want server.socket_mode error", err)
	}
	if _, err := cfg.EffectiveAdminSocketMode(); err == nil || !strings.Contains(err.Error(), "admin.socket_mode") {
		t.Fatalf("EffectiveAdminSocketMode() error = %v, want admin.socket_mode error", err)
	}
}

func TestDecodeServerSocketMode(t *testing.T) {
	unixBase := strings.Replace(
		minimalValidConfig,
		`listen: "127.0.0.1:8080"`,
		`listen: "unix:/run/nauthd/nauthd.sock"`,
		1,
	)
	withMode := func(raw string) string {
		return strings.Replace(unixBase, "server:\n", "server:\n  socket_mode: "+raw+"\n", 1)
	}

	valid := []struct {
		name string
		yaml string
		want uint32
	}{
		{name: "unset defaults to 0660", yaml: unixBase, want: 0o660},
		{name: "quoted 0660", yaml: withMode(`"0660"`), want: 0o660},
		{name: "unquoted 0660", yaml: withMode(`0660`), want: 0o660},
		{name: "three digit 660", yaml: withMode(`"660"`), want: 0o660},
		{name: "three digit 600", yaml: withMode(`"600"`), want: 0o600},
		{name: "0666", yaml: withMode(`"0666"`), want: 0o666},
		{name: "0777", yaml: withMode(`"0777"`), want: 0o777},
		{name: "777", yaml: withMode(`"777"`), want: 0o777},
		{name: "0000", yaml: withMode(`"0000"`), want: 0},
	}
	for _, tt := range valid {
		t.Run("accept "+tt.name, func(t *testing.T) {
			cfg := mustDecode(t, tt.yaml)
			got, err := cfg.EffectiveServerSocketMode()
			if err != nil {
				t.Fatalf("EffectiveServerSocketMode() error = %v", err)
			}
			if uint32(got) != tt.want {
				t.Fatalf("EffectiveServerSocketMode() = %04o, want %04o", got, tt.want)
			}
		})
	}

	invalid := []string{
		`"0668"`,
		`"0888"`,
		`"0780"`,
		`"66"`,
		`"00660"`,
		`"1000"`,
		`"0778"`,
		`"0o660"`,
		`"-0660"`,
		`"0660x"`,
		`"0777 "`,
		`"7777"`,
		`"999"`,
	}
	for _, raw := range invalid {
		t.Run("reject "+raw, func(t *testing.T) {
			_, err := decode(t, withMode(raw))
			if err == nil {
				t.Fatalf("Decode() accepted invalid socket_mode %s", raw)
			}
			if !strings.Contains(err.Error(), "server.socket_mode") {
				t.Fatalf("error = %q, want it to name server.socket_mode", err)
			}
		})
	}

	for _, listen := range []string{"127.0.0.1:8080", "localhost:8080"} {
		t.Run("reject socket_mode with TCP listen "+listen, func(t *testing.T) {
			yaml := strings.Replace(
				minimalValidConfig,
				`listen: "127.0.0.1:8080"`,
				fmt.Sprintf("listen: %q", listen),
				1,
			)
			yaml = strings.Replace(yaml, "server:\n", "server:\n  socket_mode: \"0660\"\n", 1)
			_, err := decode(t, yaml)
			if err == nil {
				t.Fatal("expected validation error for socket_mode with TCP listen")
			}
			for _, want := range []string{"server.socket_mode", "server.listen"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error = %q, want it to mention %q", err, want)
				}
			}
		})
	}
}

func TestDecodeAdminSocketMode(t *testing.T) {
	unixBase := minimalValidConfig + "admin:\n  listen: \"unix:/run/nauthd/admin.sock\"\n"
	withMode := func(raw string) string {
		return unixBase + "  socket_mode: " + raw + "\n"
	}

	valid := []struct {
		name string
		yaml string
		want uint32
	}{
		{name: "unset defaults to 0660", yaml: unixBase, want: 0o660},
		{name: "quoted 0660", yaml: withMode(`"0660"`), want: 0o660},
		{name: "unquoted 0660", yaml: withMode(`0660`), want: 0o660},
		{name: "three digit 660", yaml: withMode(`"660"`), want: 0o660},
		{name: "three digit 600", yaml: withMode(`"600"`), want: 0o600},
		{name: "0666", yaml: withMode(`"0666"`), want: 0o666},
		{name: "0777", yaml: withMode(`"0777"`), want: 0o777},
		{name: "777", yaml: withMode(`"777"`), want: 0o777},
		{name: "0000", yaml: withMode(`"0000"`), want: 0},
	}
	for _, tt := range valid {
		t.Run("accept "+tt.name, func(t *testing.T) {
			cfg := mustDecode(t, tt.yaml)
			got, err := cfg.EffectiveAdminSocketMode()
			if err != nil {
				t.Fatalf("EffectiveAdminSocketMode() error = %v", err)
			}
			if uint32(got) != tt.want {
				t.Fatalf("EffectiveAdminSocketMode() = %04o, want %04o", got, tt.want)
			}
		})
	}

	invalid := []string{
		`"0668"`,
		`"0888"`,
		`"0780"`,
		`"66"`,
		`"00660"`,
		`"1000"`,
		`"0778"`,
		`"0o660"`,
		`"-0660"`,
		`"0660x"`,
		`"0777 "`,
		`"7777"`,
		`"999"`,
	}
	for _, raw := range invalid {
		t.Run("reject "+raw, func(t *testing.T) {
			_, err := decode(t, withMode(raw))
			if err == nil {
				t.Fatalf("Decode() accepted invalid admin socket_mode %s", raw)
			}
			if !strings.Contains(err.Error(), "admin.socket_mode") {
				t.Fatalf("error = %q, want it to name admin.socket_mode", err)
			}
		})
	}

	for _, listen := range []string{"127.0.0.1:9090", "localhost:9090"} {
		t.Run("reject socket_mode with TCP listen "+listen, func(t *testing.T) {
			yaml := minimalValidConfig + fmt.Sprintf("admin:\n  listen: %q\n  socket_mode: \"0660\"\n", listen)
			_, err := decode(t, yaml)
			if err == nil {
				t.Fatal("expected validation error for admin socket_mode with TCP listen")
			}
			for _, want := range []string{"admin.socket_mode", "admin.listen"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error = %q, want it to mention %q", err, want)
				}
			}
		})
	}

	t.Run("reject socket_mode with disabled admin", func(t *testing.T) {
		yaml := minimalValidConfig + "admin:\n  socket_mode: \"0660\"\n"
		_, err := decode(t, yaml)
		if err == nil {
			t.Fatal("expected validation error for admin socket_mode while admin disabled")
		}
		if !strings.Contains(err.Error(), "admin.socket_mode") {
			t.Fatalf("error = %q, want it to name admin.socket_mode", err)
		}
	})
}

func TestDecodeExampleConfig(t *testing.T) {
	cfg, err := Load("../../../config.example.yaml")
	if err != nil {
		t.Fatalf("Load(config.example.yaml) error = %v", err)
	}
	if len(cfg.Sources) == 0 {
		t.Fatal("example config has no sources")
	}
	if cfg.Server.Listen == "" || cfg.Server.MaxRejectReasonBytes <= 0 {
		t.Fatalf("example server settings incomplete: %+v", cfg.Server)
	}
	if cfg.Log.Level == "" || cfg.Log.Output == "" {
		t.Fatalf("example log settings incomplete: %+v", cfg.Log)
	}
	if cfg.Refresh.Interval <= 0 || cfg.Refresh.HTTP.Timeout <= 0 ||
		cfg.Refresh.HTTP.MaxBytes <= 0 || cfg.Refresh.HTTP.UserAgent == "" {
		t.Fatalf("example refresh settings incomplete: %+v", cfg.Refresh)
	}
	if cfg.Admin.Listen != "" {
		t.Fatalf("example admin.listen = %q, want disabled", cfg.Admin.Listen)
	}
	if len(cfg.Whitelist.CIDRs) == 0 {
		t.Fatal("example config has no whitelist CIDRs")
	}
	var hasInline, hasSimple, hasBandage, hasTLS, hasReasonRules, hasSourceOverride bool
	for _, src := range cfg.Sources {
		switch src.Type {
		case "inline":
			hasInline = true
		case "http":
			switch src.Format {
			case "simple":
				hasSimple = true
			case "bandage-v0":
				hasBandage = true
			}
			if src.TLS != nil && src.TLS.CACert != "" && src.TLS.Cert != "" && src.TLS.Key != "" {
				hasTLS = true
			}
			if src.MaxBytes != nil && src.Timeout != nil && src.Retries != nil {
				hasSourceOverride = true
			}
		}
		if src.ReasonRegex != "" && src.ReasonFallback != nil && *src.ReasonFallback != "" {
			hasReasonRules = true
		}
	}
	if !hasInline || !hasSimple || !hasBandage || !hasTLS || !hasReasonRules || !hasSourceOverride {
		t.Fatalf("example config coverage incomplete: inline=%t simple=%t bandage=%t tls=%t reasonRules=%t sourceOverride=%t",
			hasInline, hasSimple, hasBandage, hasTLS, hasReasonRules, hasSourceOverride)
	}
}

func TestDecodeRejectsUnknownKeys(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{name: "top level", yaml: minimalValidConfig + "\nbogus: true\n"},
		{name: "server", yaml: strings.Replace(minimalValidConfig, "server:\n", "server:\n  bogus: true\n", 1)},
		{name: "source", yaml: strings.Replace(minimalValidConfig, "  - name: static-block\n", "  - name: static-block\n    bogus: true\n", 1)},
		{name: "entry", yaml: strings.Replace(minimalValidConfig, "        reason: \"static-cidr-block\"\n", "        reason: \"static-cidr-block\"\n        bogus: true\n", 1)},
		{name: "refresh http", yaml: strings.Replace(minimalValidConfig, "sources:\n", "refresh:\n  http:\n    bogus: true\nsources:\n", 1)},
		{name: "admin", yaml: strings.Replace(minimalValidConfig, "sources:\n", "admin:\n  listen: \"127.0.0.1:9090\"\n  bogus: true\nsources:\n", 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decode(t, tt.yaml); err == nil {
				t.Fatal("expected unknown key error")
			}
		})
	}
}

func TestDecodeRejectsMalformedSourcesAndEntries(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{name: "no sources", yaml: "server:\n  listen: \"127.0.0.1:8080\"\n"},
		{name: "empty source name", yaml: `
sources:
  - type: inline
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "duplicate source names", yaml: `
sources:
  - name: dup
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
  - name: dup
    type: inline
    entries:
      - cidr: "198.51.100.0/24"
`},
		{name: "missing type", yaml: `
sources:
  - name: static-block
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "http format unsupported", yaml: `
sources:
  - name: remote
    type: http
    format: unknown
    url: "http://example.test/report.json"
`},
		{name: "http missing url", yaml: `
sources:
  - name: remote
    type: http
    format: simple
`},
		{name: "http bad url scheme", yaml: `
sources:
  - name: remote
    type: http
    format: simple
    url: "ftp://example.test/report.json"
`},
		{name: "http forbids entries", yaml: `
sources:
  - name: remote
    type: http
    format: simple
    url: "http://example.test/report.json"
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "unknown type", yaml: `
sources:
  - name: static-block
    type: bogus
`},
		{name: "inline forbids url", yaml: `
sources:
  - name: static-block
    type: inline
    url: "http://example.test/report.json"
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "inline forbids format", yaml: `
sources:
  - name: static-block
    type: inline
    format: simple
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "inline forbids tls", yaml: `
sources:
  - name: static-block
    type: inline
    tls:
      ca_cert: "/tmp/ca.pem"
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "inline forbids max_bytes", yaml: `
sources:
  - name: static-block
    type: inline
    max_bytes: 1024
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "inline forbids timeout", yaml: `
sources:
  - name: static-block
    type: inline
    timeout: 5s
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "inline forbids retries", yaml: `
sources:
  - name: static-block
    type: inline
    retries: 1
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "empty entries", yaml: `
sources:
  - name: static-block
    type: inline
    entries: []
`},
		{name: "entry missing cidr", yaml: `
sources:
  - name: static-block
    type: inline
    entries:
      - reason: "static-cidr-block"
`},
		{name: "entry unparseable cidr", yaml: `
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "not-a-cidr"
        reason: "static-cidr-block"
`},
		{name: "entry plain IP is not CIDR", yaml: `
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.7"
        reason: "static-cidr-block"
`},
		{name: "entry empty user_agent", yaml: `
sources:
  - name: static-block
    type: inline
    entries:
      - user_agent: ""
        reason: "static-ua-block"
`},
		{name: "entry both cidr and user_agent", yaml: `
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        user_agent: "BadBot/1.0"
        reason: "both"
`},
		{name: "invalid whitelist cidr", yaml: `
whitelist:
  cidrs:
    - "not-a-cidr"
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decode(t, tt.yaml); err == nil {
				t.Fatal("expected config error")
			}
		})
	}
}

func TestDecodeRejectsNonPositiveSourceOverrides(t *testing.T) {
	base := func(extra string) string {
		return fmt.Sprintf(`
sources:
  - name: remote-simple
    type: http
    format: simple
    url: "http://acl.example/report.json"
%s`, extra)
	}
	tests := []struct {
		name string
		yaml string
	}{
		{name: "http zero timeout", yaml: base("    timeout: 0s\n")},
		{name: "http negative timeout", yaml: base("    timeout: -1s\n")},
		{name: "http zero max_bytes", yaml: base("    max_bytes: 0\n")},
		{name: "http negative max_bytes", yaml: base("    max_bytes: -1\n")},
		{name: "http negative retries", yaml: base("    retries: -1\n")},
		{name: "inline zero max_bytes", yaml: `
sources:
  - name: static-block
    type: inline
    max_bytes: 0
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "inline zero timeout", yaml: `
sources:
  - name: static-block
    type: inline
    timeout: 0s
    entries:
      - cidr: "203.0.113.0/24"
`},
		{name: "inline retries", yaml: `
sources:
  - name: static-block
    type: inline
    retries: 0
    entries:
      - cidr: "203.0.113.0/24"
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decode(t, tt.yaml); err == nil {
				t.Fatal("expected config error")
			}
		})
	}
}

func TestDecodeReasonRulesValidation(t *testing.T) {
	sourceConfig := func(extra string, reason string) string {
		return fmt.Sprintf(`
sources:
  - name: static-block
    type: inline
%s    entries:
      - cidr: "203.0.113.0/24"
        reason: %q
`, extra, reason)
	}

	t.Run("missing reason is allowed and falls back at load", func(t *testing.T) {
		if _, err := decode(t, sourceConfig("", "")); err != nil {
			t.Fatalf("Decode() error = %v, want nil", err)
		}
	})
	t.Run("invalid candidate reason is allowed and falls back", func(t *testing.T) {
		if _, err := decode(t, sourceConfig("", "bad reason:with colon")); err != nil {
			t.Fatalf("Decode() error = %v, want nil", err)
		}
	})
	t.Run("invalid regex fails", func(t *testing.T) {
		if _, err := decode(t, sourceConfig("    reason_regex: \"[\"\n", "ok")); err == nil {
			t.Fatal("expected invalid regex error")
		}
	})

	invalidFallbacks := []struct {
		name    string
		extra   string
		fallbac string
	}{
		{name: "empty explicit fallback", extra: "    reason_fallback: \"\"\n", fallbac: ""},
		{name: "colon fallback", extra: "    reason_fallback: \"bad:fallback\"\n", fallbac: "bad:fallback"},
		{name: "whitespace fallback", extra: "    reason_fallback: \"bad fallback\"\n", fallbac: "bad fallback"},
		{name: "non-ascii fallback", extra: "    reason_fallback: \"caf\\u00e9\"\n", fallbac: "café"},
		{name: "too long fallback", extra: "    reason_fallback: \"" + strings.Repeat("a", 257) + "\"\n", fallbac: strings.Repeat("a", 257)},
		{name: "regex mismatch fallback", extra: "    reason_regex: \"^[a-z]+$\"\n    reason_fallback: \"UPPER\"\n", fallbac: "UPPER"},
		{name: "default name fails built-in", extra: "", fallbac: "ignored"},
	}
	for _, tt := range invalidFallbacks {
		t.Run(tt.name, func(t *testing.T) {
			yaml := sourceConfig(tt.extra, "ok")
			if tt.name == "default name fails built-in" {
				yaml = strings.Replace(yaml, "name: static-block", "name: \"bad:name\"", 1)
			}
			if _, err := decode(t, yaml); err == nil {
				t.Fatal("expected invalid fallback error")
			}
		})
	}

	t.Run("default source name fallback valid", func(t *testing.T) {
		if _, err := decode(t, sourceConfig("    reason_regex: \"^[a-z-]+$\"\n", "Invalid")); err != nil {
			t.Fatalf("Decode() error = %v, want nil", err)
		}
	})
}

func TestDecodeMaxRejectReasonBytesMinimum(t *testing.T) {
	configWithCap := func(capValue int) string {
		return strings.Replace(minimalValidConfig, "server:\n", fmt.Sprintf("server:\n  max_reject_reason_bytes: %d\n", capValue), 1)
	}
	if _, err := decode(t, configWithCap(256)); err != nil {
		t.Fatalf("Decode() with max_reject_reason_bytes=256 error = %v, want nil", err)
	}
	for _, invalid := range []int{-1, 0, 1, 255} {
		t.Run(fmt.Sprintf("reject %d", invalid), func(t *testing.T) {
			if _, err := decode(t, configWithCap(invalid)); err == nil {
				t.Fatalf("expected validation error for max_reject_reason_bytes=%d", invalid)
			}
		})
	}
}

func TestDecodeServerAndLogValidation(t *testing.T) {
	badConfigs := []string{
		strings.Replace(minimalValidConfig, `listen: "127.0.0.1:8080"`, `listen: ""`, 1),
		strings.Replace(minimalValidConfig, "server:\n", "server:\n  max_reject_reason_bytes: 0\n", 1),
		strings.Replace(minimalValidConfig, "level: debug", "level: trace", 1),
		strings.Replace(minimalValidConfig, "output: stdout", `output: ""`, 1),
		strings.Replace(minimalValidConfig, "sources:\n", "refresh:\n  interval: 0s\nsources:\n", 1),
		strings.Replace(minimalValidConfig, "sources:\n", "refresh:\n  http:\n    timeout: 0s\nsources:\n", 1),
		strings.Replace(minimalValidConfig, "sources:\n", "refresh:\n  http:\n    retries: -1\nsources:\n", 1),
		strings.Replace(minimalValidConfig, "sources:\n", "refresh:\n  http:\n    max_bytes: 0\nsources:\n", 1),
	}
	for i, yaml := range badConfigs {
		if _, err := decode(t, yaml); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestDecodeAcceptsHTTPSimpleSourceAndEffectiveOverrides(t *testing.T) {
	cfg := mustDecode(t, `
refresh:
  http:
    timeout: 4s
    retries: 3
    max_bytes: 2048
    user_agent: "custom-ua"
sources:
  - name: remote-simple
    type: http
    format: simple
    url: "https://acl.example/report.json"
    max_bytes: 1024
    timeout: 2s
    retries: 0
    reason_regex: "^[a-z0-9._-]+$"
    reason_fallback: "remote-fallback"
  - name: remote-defaults
    type: http
    format: simple
    url: "http://acl.example/report.json"
`)
	if len(cfg.Sources) != 2 {
		t.Fatalf("sources = %+v", cfg.Sources)
	}
	first := &cfg.Sources[0]
	if got := cfg.EffectiveMaxBytes(first); got != 1024 {
		t.Fatalf("effective max_bytes = %d, want 1024", got)
	}
	if got := cfg.EffectiveTimeout(first); got != 2*time.Second {
		t.Fatalf("effective timeout = %v, want 2s", got)
	}
	if got := cfg.EffectiveRetries(first); got != 0 {
		t.Fatalf("effective retries = %d, want 0", got)
	}
	second := &cfg.Sources[1]
	if got := cfg.EffectiveMaxBytes(second); got != 2048 {
		t.Fatalf("default effective max_bytes = %d, want 2048", got)
	}
	if got := cfg.EffectiveTimeout(second); got != 4*time.Second {
		t.Fatalf("default effective timeout = %v, want 4s", got)
	}
	if got := cfg.EffectiveRetries(second); got != 3 {
		t.Fatalf("default effective retries = %d, want 3", got)
	}
}

func TestDecodeHTTPSourceTLSValidation(t *testing.T) {
	base := func(tlsBlock string) string {
		return fmt.Sprintf(`
sources:
  - name: remote-tls
    type: http
    format: simple
    url: "https://acl.example/report.json"
%s`, tlsBlock)
	}

	accepted := []struct {
		name string
		yaml string
	}{
		{name: "https without tls", yaml: base("")},
		{name: "https with ca_cert only", yaml: base("    tls:\n      ca_cert: \"/tmp/ca.pem\"\n")},
		{name: "https with cert and key", yaml: base("    tls:\n      cert: \"/tmp/client.pem\"\n      key: \"/tmp/client.key\"\n")},
		{name: "https with all tls fields", yaml: base("    tls:\n      ca_cert: \"/tmp/ca.pem\"\n      cert: \"/tmp/client.pem\"\n      key: \"/tmp/client.key\"\n")},
		{name: "https with empty tls block", yaml: base("    tls: {}\n")},
		{name: "http without tls", yaml: strings.Replace(base(""), "https://", "http://", 1)},
	}
	for _, tt := range accepted {
		t.Run("accept "+tt.name, func(t *testing.T) {
			if _, err := decode(t, tt.yaml); err != nil {
				t.Fatalf("Decode() error = %v, want nil", err)
			}
		})
	}

	rejected := []struct {
		name string
		yaml string
	}{
		{name: "cert without key", yaml: base("    tls:\n      cert: \"/tmp/client.pem\"\n")},
		{name: "key without cert", yaml: base("    tls:\n      key: \"/tmp/client.key\"\n")},
		{name: "unknown tls field", yaml: base("    tls:\n      bogus: \"value\"\n")},
		{name: "tls on http url", yaml: strings.Replace(base("    tls:\n      ca_cert: \"/tmp/ca.pem\"\n"), "https://", "http://", 1)},
		{name: "empty tls block on http url", yaml: strings.Replace(base("    tls: {}\n"), "https://", "http://", 1)},
	}
	for _, tt := range rejected {
		t.Run("reject "+tt.name, func(t *testing.T) {
			if _, err := decode(t, tt.yaml); err == nil {
				t.Fatal("expected config error")
			}
		})
	}
}

func withPolicy(policyYAML string) string {
	return minimalValidConfig + "\n" + policyYAML
}

func TestDecodePolicyAbsentAndEmptyAllowByDefault(t *testing.T) {
	cfg := mustDecode(t, minimalValidConfig)
	if cfg.CompiledPolicy() == nil {
		t.Fatal("CompiledPolicy() = nil, want compiled empty policy")
	}
	if got := cfg.CompiledPolicy().Evaluate(client.Identity{URI: "/anything"}); !got.Allowed {
		t.Fatalf("absent policy Evaluate() = %+v, want allow", got)
	}

	cfg = mustDecode(t, withPolicy(`
policy:
  rules: []
`))
	if got := cfg.CompiledPolicy().Evaluate(client.Identity{URI: "/anything"}); !got.Allowed {
		t.Fatalf("empty policy Evaluate() = %+v, want allow", got)
	}
}

func TestDecodeValidPolicy(t *testing.T) {
	cfg := mustDecode(t, withPolicy(`
policy:
  reason_regex: '^dsl-[a-z0-9-]+$'
  rules:
    - name: block-admin
      filter: '(uri prefix "/admin" and not agent keyword "trusted") or agent regex "^BadBot/"'
      deny:
        reason: "dsl-blocked"
    - name: throttle-media
      filter: 'uri prefix "/media/" and not src 10.0.0.0/8'
      allow:
        bandwidth: 102400
    - name: route-legacy
      filter: 'uri prefix "/legacy/"'
      goto:
        rule: block-legacy
    - name: block-legacy
      filter: 'uri prefix "/legacy/" and not agent keyword "trusted"'
      deny:
        reason: "dsl-blocked"
`))
	program := cfg.CompiledPolicy()
	if program == nil {
		t.Fatal("CompiledPolicy() = nil")
	}
	got := program.Evaluate(client.Identity{URI: "/admin/secret", UserAgent: "Mozilla"})
	if got.Allowed || got.RejectReason != "dsl-blocked" {
		t.Fatalf("Evaluate(admin) = %+v, want deny dsl-blocked", got)
	}
	got = program.Evaluate(client.Identity{URI: "/media/x"})
	if !got.Allowed || got.BandwidthLimit != 102400 {
		t.Fatalf("Evaluate(media) = %+v, want allow bandwidth 102400", got)
	}
	got = program.Evaluate(client.Identity{URI: "/legacy/x", UserAgent: "BadBot/1.0"})
	if got.Allowed || got.RejectReason != "dsl-blocked" {
		t.Fatalf("Evaluate(legacy) = %+v, want goto deny dsl-blocked", got)
	}
}

func TestDecodePolicyAllowActionWithoutBandwidth(t *testing.T) {
	cfg := mustDecode(t, withPolicy(`
policy:
  rules:
    - name: allow-all-paths
      filter: 'uri prefix "/"'
      allow: {}
`))
	got := cfg.CompiledPolicy().Evaluate(client.Identity{URI: "/x"})
	if !got.Allowed || got.BandwidthLimit != 0 {
		t.Fatalf("Evaluate() = %+v, want allow without bandwidth", got)
	}
}

func TestDecodeRejectsUnknownPolicyKeys(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "unknown policy key",
			yaml: `
policy:
  unknown: true
`,
		},
		{
			name: "unknown rule key",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      allow: {}
      extra: true
`,
		},
		{
			name: "generic action wrapper disallowed",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      action: allow
`,
		},
		{
			name: "unknown allow key",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      allow:
        bandwidth: 10
        reason: nope
`,
		},
		{
			name: "unknown deny key",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      deny:
        reason: why
        bandwidth: 10
`,
		},
		{
			name: "unknown goto key",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      goto:
        rule: r
        bandwidth: 10
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decode(t, withPolicy(tt.yaml)); err == nil {
				t.Fatal("Decode() error = nil, want error")
			}
		})
	}
}

func TestDecodeRejectsInvalidPolicy(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantContain string
	}{
		{
			name: "empty filter",
			yaml: `
policy:
  rules:
    - name: r
      filter: ""
      allow: {}
`,
			wantContain: "filter must not be empty",
		},
		{
			name: "invalid filter syntax",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/" and'
      allow: {}
`,
			wantContain: "filter",
		},
		{
			name: "invalid CIDR",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'src 300.0.0.0/8'
      allow: {}
`,
			wantContain: "invalid CIDR",
		},
		{
			name: "invalid regex",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri regex "("'
      allow: {}
`,
			wantContain: "invalid regex",
		},
		{
			name: "invalid string escape",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "a\q"'
      allow: {}
`,
			wantContain: "invalid escape",
		},
		{
			name: "duplicate names",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/a"'
      allow: {}
    - name: r
      filter: 'uri prefix "/b"'
      allow: {}
`,
			wantContain: "duplicate Policy rule name",
		},
		{
			name: "no action",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
`,
			wantContain: "exactly one of allow, deny, or goto",
		},
		{
			name: "multiple actions",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      allow: {}
      deny:
        reason: why
`,
			wantContain: "exactly one of allow, deny, or goto",
		},
		{
			name: "missing goto target",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      goto:
        rule: missing
`,
			wantContain: "does not exist",
		},
		{
			name: "goto cycle",
			yaml: `
policy:
  rules:
    - name: a
      filter: 'uri prefix "/"'
      goto:
        rule: b
    - name: b
      filter: 'uri prefix "/"'
      goto:
        rule: a
`,
			wantContain: "goto cycle",
		},
		{
			name: "goto fallthrough cycle",
			yaml: `
policy:
  rules:
    - name: a
      filter: 'uri prefix "/never"'
      deny:
        reason: "a-deny"
    - name: b
      filter: 'uri prefix "/x"'
      goto:
        rule: a
    - name: c
      filter: 'uri prefix "/x"'
      deny:
        reason: "c-deny"
`,
			wantContain: "goto cycle",
		},
		{
			name: "empty deny reason",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      deny:
        reason: ""
`,
			wantContain: "invalid deny.reason",
		},
		{
			name: "deny reason with colon",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      deny:
        reason: "a:b"
`,
			wantContain: "invalid deny.reason",
		},
		{
			name: "deny reason rejected by reason_regex",
			yaml: `
policy:
  reason_regex: '^dsl-'
  rules:
    - name: r
      filter: 'uri prefix "/"'
      deny:
        reason: other
`,
			wantContain: "does not match policy.reason_regex",
		},
		{
			name: "invalid policy reason_regex",
			yaml: `
policy:
  reason_regex: '('
  rules: []
`,
			wantContain: "policy.reason_regex",
		},
		{
			name: "zero bandwidth",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      allow:
        bandwidth: 0
`,
			wantContain: "allow.bandwidth must be positive",
		},
		{
			name: "negative bandwidth",
			yaml: `
policy:
  rules:
    - name: r
      filter: 'uri prefix "/"'
      allow:
        bandwidth: -5
`,
			wantContain: "allow.bandwidth must be positive",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decode(t, withPolicy(tt.yaml))
			if err == nil {
				t.Fatal("Decode() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantContain) {
				t.Fatalf("Decode() error = %q, want containing %q", err, tt.wantContain)
			}
		})
	}
}

func TestDecodePolicyFilterMacros(t *testing.T) {
	cfg := mustDecode(t, withPolicy(`
policy:
  filter_macros:
    bad_bot: 'agent regex "^BadBot/"'
    bad_path: 'uri prefix "/admin"'
  rules:
    - name: deny-bot-admin
      filter: 'macro bad_bot and macro bad_path'
      deny:
        reason: "dsl-blocked"
`))
	program := cfg.CompiledPolicy()
	got := program.Evaluate(client.Identity{URI: "/admin/users", UserAgent: "BadBot/1.0"})
	if got.Allowed || got.RejectReason != "dsl-blocked" {
		t.Fatalf("Evaluate() = %+v, want deny dsl-blocked", got)
	}
	got = program.Evaluate(client.Identity{URI: "/admin/users", UserAgent: "Mozilla/5.0"})
	if !got.Allowed {
		t.Fatalf("Evaluate() = %+v, want allow", got)
	}
}

func TestDecodeRejectsInvalidPolicyFilterMacros(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantContain string
	}{
		{
			name: "unknown macro in rule",
			yaml: `
policy:
  filter_macros:
    x: 'uri prefix "/"'
  rules:
    - name: r
      filter: 'macro missing'
      allow: {}
`,
			wantContain: `unknown macro "missing"`,
		},
		{
			name: "unknown macro in definition",
			yaml: `
policy:
  filter_macros:
    x: 'macro missing'
`,
			wantContain: `unknown macro "missing"`,
		},
		{
			name: "macro cycle",
			yaml: `
policy:
  filter_macros:
    x: 'macro y'
    y: 'macro x'
`,
			wantContain: "macro cycle",
		},
		{
			name: "invalid macro name",
			yaml: `
policy:
  filter_macros:
    bad name: 'uri prefix "/"'
`,
			wantContain: "must contain only letters",
		},
		{
			name: "invalid macro snippet",
			yaml: `
policy:
  filter_macros:
    x: 'uri regex "("'
`,
			wantContain: "invalid regex",
		},
		{
			name: "non-string macro snippet",
			yaml: `
policy:
  filter_macros:
    x:
      - 'uri prefix "/"'
`,
			wantContain: "cannot unmarshal",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decode(t, withPolicy(tt.yaml))
			if err == nil {
				t.Fatal("Decode() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantContain) {
				t.Fatalf("Decode() error = %q, want containing %q", err, tt.wantContain)
			}
		})
	}
}
