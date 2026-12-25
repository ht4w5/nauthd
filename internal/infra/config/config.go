// Package config loads and validates nauthd's strict YAML configuration.
package config

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/policy"
	"github.com/ht4w5/nauthd/internal/identity"
	"github.com/ht4w5/nauthd/internal/infra/listen"
)

type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Admin     AdminConfig     `yaml:"admin"`
	Log       LogConfig       `yaml:"log"`
	Refresh   RefreshConfig   `yaml:"refresh"`
	Whitelist WhitelistConfig `yaml:"whitelist"`
	Sources   []SourceConfig  `yaml:"sources"`
	Policy    PolicyConfig    `yaml:"policy"`

	compiledPolicy *policy.Program
}

type AdminConfig struct {
	Listen     string `yaml:"listen"`
	SocketMode string `yaml:"socket_mode"`
}

type ServerConfig struct {
	Listen               string `yaml:"listen"`
	SocketMode           string `yaml:"socket_mode"`
	MaxRejectReasonBytes int    `yaml:"max_reject_reason_bytes"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Output string `yaml:"output"`
}

type RefreshConfig struct {
	Interval time.Duration `yaml:"interval"`
	HTTP     HTTPDefaults  `yaml:"http"`
}

type HTTPDefaults struct {
	Timeout   time.Duration `yaml:"timeout"`
	Retries   int           `yaml:"retries"`
	MaxBytes  int64         `yaml:"max_bytes"`
	UserAgent string        `yaml:"user_agent"`
}

type WhitelistConfig struct {
	CIDRs []string `yaml:"cidrs"`
}

type SourceConfig struct {
	Name           string             `yaml:"name"`
	Type           string             `yaml:"type"`
	Format         string             `yaml:"format"`
	URL            string             `yaml:"url"`
	MaxBytes       *int64             `yaml:"max_bytes"`
	Timeout        *time.Duration     `yaml:"timeout"`
	Retries        *int               `yaml:"retries"`
	ReasonRegex    string             `yaml:"reason_regex"`
	ReasonFallback *string            `yaml:"reason_fallback"`
	TLS            *TLSConfig         `yaml:"tls"`
	Entries        []InlineRuleConfig `yaml:"entries"`
}

type TLSConfig struct {
	CACert string `yaml:"ca_cert"`
	Cert   string `yaml:"cert"`
	Key    string `yaml:"key"`
}

type InlineRuleConfig struct {
	CIDR      string `yaml:"cidr"`
	UserAgent string `yaml:"user_agent"`
	Reason    string `yaml:"reason"`
}

type PolicyConfig struct {
	ReasonRegex string             `yaml:"reason_regex"`
	Rules       []PolicyRuleConfig `yaml:"rules"`
}

type PolicyRuleConfig struct {
	Name   string             `yaml:"name"`
	Filter string             `yaml:"filter"`
	Allow  *PolicyAllowConfig `yaml:"allow"`
	Deny   *PolicyDenyConfig  `yaml:"deny"`
	Goto   *PolicyGotoConfig  `yaml:"goto"`
}

type PolicyAllowConfig struct {
	Bandwidth *int64 `yaml:"bandwidth"`
}

type PolicyDenyConfig struct {
	Reason string `yaml:"reason"`
}

type PolicyGotoConfig struct {
	Rule string `yaml:"rule"`
}

func Defaults() Config {
	return Config{
		Server: ServerConfig{
			Listen:               "0.0.0.0:8080",
			MaxRejectReasonBytes: acl.DefaultMaxRejectReasonBytes,
		},
		Log: LogConfig{
			Level:  "info",
			Output: "stderr",
		},
		Refresh: RefreshConfig{
			Interval: 60 * time.Second,
			HTTP: HTTPDefaults{
				Timeout:   10 * time.Second,
				Retries:   2,
				MaxBytes:  8 * 1024 * 1024,
				UserAgent: identity.UserAgent(),
			},
		},
	}
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config %q: %w", path, err)
	}
	defer f.Close()
	return Decode(f)
}

func Decode(r io.Reader) (*Config, error) {
	cfg := Defaults()
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if err == io.EOF {
			return nil, fmt.Errorf("config is empty")
		}
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Refresh.HTTP.UserAgent == "" {
		cfg.Refresh.HTTP.UserAgent = identity.UserAgent()
	}
	cfg.Admin.Listen = strings.TrimSpace(cfg.Admin.Listen)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server.Listen) == "" {
		return fmt.Errorf("server.listen must not be empty")
	}
	if err := validateListenAddr(c.Server.Listen); err != nil {
		return fmt.Errorf("server.listen %q: %w", c.Server.Listen, err)
	}
	if err := validateSocketModeSetting("server", c.Server.Listen, c.Server.SocketMode); err != nil {
		return err
	}
	if strings.TrimSpace(c.Admin.Listen) != "" {
		if err := validateListenAddr(c.Admin.Listen); err != nil {
			return fmt.Errorf("admin.listen %q: %w", c.Admin.Listen, err)
		}
	}
	if err := validateSocketModeSetting("admin", c.Admin.Listen, c.Admin.SocketMode); err != nil {
		return err
	}
	if c.Server.MaxRejectReasonBytes < acl.MaxReasonBytes {
		return fmt.Errorf(
			"server.max_reject_reason_bytes must be at least %d (maximum Reason size)",
			acl.MaxReasonBytes,
		)
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log.level must be one of debug, info, warn, error (got %q)", c.Log.Level)
	}
	if strings.TrimSpace(c.Log.Output) == "" {
		return fmt.Errorf("log.output must not be empty")
	}
	if c.Refresh.Interval <= 0 {
		return fmt.Errorf("refresh.interval must be positive")
	}
	if c.Refresh.HTTP.Timeout <= 0 {
		return fmt.Errorf("refresh.http.timeout must be positive")
	}
	if c.Refresh.HTTP.Retries < 0 {
		return fmt.Errorf("refresh.http.retries must not be negative")
	}
	if c.Refresh.HTTP.MaxBytes <= 0 {
		return fmt.Errorf("refresh.http.max_bytes must be positive")
	}
	for i, raw := range c.Whitelist.CIDRs {
		if _, err := acl.ParsePrefix(raw); err != nil {
			return fmt.Errorf("whitelist.cidrs[%d]: %w", i, err)
		}
	}
	if len(c.Sources) == 0 {
		return fmt.Errorf("at least one source is required")
	}
	seenNames := make(map[string]struct{}, len(c.Sources))
	for i := range c.Sources {
		src := &c.Sources[i]
		if strings.TrimSpace(src.Name) == "" {
			return fmt.Errorf("sources[%d].name must not be empty", i)
		}
		if _, dup := seenNames[src.Name]; dup {
			return fmt.Errorf("duplicate source name %q", src.Name)
		}
		seenNames[src.Name] = struct{}{}
		if err := validateSource(src); err != nil {
			return fmt.Errorf("source %q: %w", src.Name, err)
		}
	}
	if err := c.validatePolicy(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validatePolicy() error {
	rules := make([]policy.Rule, 0, len(c.Policy.Rules))
	for i, raw := range c.Policy.Rules {
		if raw.Allow != nil && raw.Allow.Bandwidth != nil && *raw.Allow.Bandwidth <= 0 {
			return fmt.Errorf("policy.rules[%d] %q: allow.bandwidth must be positive", i, raw.Name)
		}
		rule := policy.Rule{
			Name:   raw.Name,
			Filter: raw.Filter,
		}
		if raw.Allow != nil {
			var bandwidth int64
			if raw.Allow.Bandwidth != nil {
				bandwidth = *raw.Allow.Bandwidth
			}
			rule.Allow = &policy.AllowAction{Bandwidth: bandwidth}
		}
		if raw.Deny != nil {
			rule.Deny = &policy.DenyAction{Reason: raw.Deny.Reason}
		}
		if raw.Goto != nil {
			rule.Goto = &policy.GotoAction{Rule: raw.Goto.Rule}
		}
		rules = append(rules, rule)
	}
	program, err := policy.Compile(rules, c.Policy.ReasonRegex)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	c.compiledPolicy = program
	return nil
}

// CompiledPolicy returns the compiled inline DSL policy, or nil when the
// policy has not been validated.
func (c *Config) CompiledPolicy() *policy.Program {
	if c == nil {
		return nil
	}
	return c.compiledPolicy
}

// EffectiveServerSocketMode returns the configured Unix socket mode or the
// default 0660 when socket_mode is unset.
func (c *Config) EffectiveServerSocketMode() (os.FileMode, error) {
	return effectiveSocketMode("server", c.Server.SocketMode)
}

// EffectiveAdminSocketMode returns the configured admin Unix socket mode or
// the default 0660 when socket_mode is unset.
func (c *Config) EffectiveAdminSocketMode() (os.FileMode, error) {
	return effectiveSocketMode("admin", c.Admin.SocketMode)
}

func effectiveSocketMode(section, raw string) (os.FileMode, error) {
	if raw == "" {
		return os.FileMode(0o660), nil
	}
	mode, err := parseSocketMode(raw)
	if err != nil {
		return 0, fmt.Errorf("%s.socket_mode %q: %w", section, raw, err)
	}
	return mode, nil
}

func validateSocketModeSetting(section, addr, mode string) error {
	if mode == "" {
		return nil
	}
	if !listen.IsUnix(addr) {
		return fmt.Errorf("%s.socket_mode is only allowed when %s.listen is a unix socket", section, section)
	}
	if _, err := parseSocketMode(mode); err != nil {
		return fmt.Errorf("%s.socket_mode %q: %w", section, mode, err)
	}
	return nil
}

func parseSocketMode(raw string) (os.FileMode, error) {
	if len(raw) < 3 || len(raw) > 4 {
		return 0, fmt.Errorf("must be three or four octal digits")
	}
	var n uint64
	for _, r := range raw {
		if r < '0' || r > '7' {
			return 0, fmt.Errorf("must be three or four octal digits")
		}
		n = n*8 + uint64(r-'0')
	}
	if n > 0o777 {
		return 0, fmt.Errorf("must be at most 0777")
	}
	return os.FileMode(n), nil
}

// EffectiveMaxBytes returns the Source max_bytes override or the refresh.http
// default when unset.
func (c *Config) EffectiveMaxBytes(src *SourceConfig) int64 {
	if src.MaxBytes != nil {
		return *src.MaxBytes
	}
	return c.Refresh.HTTP.MaxBytes
}

// EffectiveTimeout returns the Source timeout override or the refresh.http
// default when unset.
func (c *Config) EffectiveTimeout(src *SourceConfig) time.Duration {
	if src.Timeout != nil {
		return *src.Timeout
	}
	return c.Refresh.HTTP.Timeout
}

// EffectiveRetries returns the Source retries override or the refresh.http
// default when unset.
func (c *Config) EffectiveRetries(src *SourceConfig) int {
	if src.Retries != nil {
		return *src.Retries
	}
	return c.Refresh.HTTP.Retries
}

func validateListenAddr(raw string) error {
	if strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("must not contain whitespace")
	}
	if listen.IsUnix(raw) {
		path, _ := strings.CutPrefix(raw, "unix:")
		return listen.ValidateUnixPath(path)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("must be a host:port listen address: %w", err)
	}
	if port == "" {
		return fmt.Errorf("port must not be empty")
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return fmt.Errorf("port %q must be numeric", port)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("port %q must be between 0 and 65535", port)
	}
	if host == "" {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !validListenHostname(host) {
		return fmt.Errorf("host %q must be an IP address or hostname", host)
	}
	return nil
}

func validListenHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
				continue
			}
			if ch == '-' && i != 0 && i != len(label)-1 {
				continue
			}
			return false
		}
	}
	return true
}

func validateSource(src *SourceConfig) error {
	switch src.Type {
	case "inline":
		return validateInlineSource(src)
	case "http":
		return validateHTTPSource(src)
	case "":
		return fmt.Errorf("type is required")
	default:
		return fmt.Errorf("unsupported type %q (only inline and http are supported)", src.Type)
	}
}

func validateReasonRules(src *SourceConfig) error {
	fallback := src.Name
	if src.ReasonFallback != nil {
		fallback = *src.ReasonFallback
	}
	if _, err := acl.NewReasonRules(src.ReasonRegex, fallback); err != nil {
		return err
	}
	return nil
}

func validateInlineSource(src *SourceConfig) error {
	if src.URL != "" {
		return fmt.Errorf("inline source forbids url")
	}
	if src.Format != "" {
		return fmt.Errorf("inline source forbids format")
	}
	if src.TLS != nil {
		return fmt.Errorf("inline source forbids tls")
	}
	if src.MaxBytes != nil {
		return fmt.Errorf("inline source forbids max_bytes")
	}
	if src.Timeout != nil {
		return fmt.Errorf("inline source forbids timeout")
	}
	if src.Retries != nil {
		return fmt.Errorf("inline source forbids retries")
	}
	if len(src.Entries) == 0 {
		return fmt.Errorf("entries must not be empty")
	}
	if err := validateReasonRules(src); err != nil {
		return err
	}
	for i, rule := range src.Entries {
		hasCIDR := strings.TrimSpace(rule.CIDR) != ""
		hasUA := rule.UserAgent != ""
		switch {
		case hasCIDR && hasUA:
			return fmt.Errorf("entries[%d]: exactly one of cidr or user_agent is allowed", i)
		case !hasCIDR && !hasUA:
			return fmt.Errorf("entries[%d]: one of cidr or user_agent is required", i)
		case hasCIDR:
			if _, err := acl.ParsePrefix(rule.CIDR); err != nil {
				return fmt.Errorf("entries[%d]: %w", i, err)
			}
		}
	}
	return nil
}

func validateTLSConfig(parsedURL *url.URL, tlsCfg *TLSConfig) error {
	if parsedURL.Scheme != "https" {
		return fmt.Errorf("tls is only allowed with an https url")
	}
	hasCert := strings.TrimSpace(tlsCfg.Cert) != ""
	hasKey := strings.TrimSpace(tlsCfg.Key) != ""
	if hasCert != hasKey {
		return fmt.Errorf("tls.cert and tls.key must be provided together")
	}
	return nil
}

func validateHTTPSource(src *SourceConfig) error {
	if strings.TrimSpace(src.URL) == "" {
		return fmt.Errorf("url is required")
	}
	parsed, err := url.Parse(src.URL)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return fmt.Errorf("url %q must be an absolute http or https URL", src.URL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("url %q must use http or https", src.URL)
	}
	switch src.Format {
	case "simple", "bandage-v0":
	case "":
		return fmt.Errorf("format is required")
	default:
		return fmt.Errorf("unsupported format %q (only simple and bandage-v0 are supported)", src.Format)
	}
	if len(src.Entries) != 0 {
		return fmt.Errorf("http source forbids entries")
	}
	if src.TLS != nil {
		if err := validateTLSConfig(parsed, src.TLS); err != nil {
			return err
		}
	}
	if src.MaxBytes != nil && *src.MaxBytes <= 0 {
		return fmt.Errorf("max_bytes must be positive")
	}
	if src.Timeout != nil && *src.Timeout <= 0 {
		return fmt.Errorf("timeout must be positive")
	}
	if src.Retries != nil && *src.Retries < 0 {
		return fmt.Errorf("retries must not be negative")
	}
	return validateReasonRules(src)
}
