package acl

import (
	"strings"
	"testing"
)

func TestValidReason(t *testing.T) {
	maxReason := strings.Repeat("a", 256)
	tests := []struct {
		name   string
		reason string
		want   bool
	}{
		{name: "single char", reason: "a", want: true},
		{name: "word", reason: "abuse", want: true},
		{name: "printable boundary chars", reason: "!~", want: true},
		{name: "letters digits underscores hyphens", reason: "A-Z_0-9", want: true},
		{name: "max length", reason: maxReason, want: true},
		{name: "empty", reason: "", want: false},
		{name: "over max length", reason: strings.Repeat("a", 257), want: false},
		{name: "space", reason: "has space", want: false},
		{name: "colon", reason: "a:b", want: false},
		{name: "newline", reason: "abuse\n", want: false},
		{name: "tab", reason: "abuse\t", want: false},
		{name: "nul", reason: "\x00", want: false},
		{name: "control", reason: "\x1f", want: false},
		{name: "delete", reason: "\x7f", want: false},
		{name: "non-ascii", reason: "café", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ValidReason(tt.reason); got != tt.want {
				t.Fatalf("ValidReason(%q) = %v, want %v", tt.reason, got, tt.want)
			}
		})
	}
}

func TestNewReasonRulesAcceptsValidRules(t *testing.T) {
	tests := []struct {
		name     string
		pattern  string
		fallback string
	}{
		{name: "no regex", pattern: "", fallback: "source-name"},
		{name: "regex matching fallback", pattern: "^[a-z-]+$", fallback: "abuse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, err := NewReasonRules(tt.pattern, tt.fallback)
			if err != nil {
				t.Fatalf("NewReasonRules(%q, %q) error = %v", tt.pattern, tt.fallback, err)
			}
			if rules.Fallback() != tt.fallback {
				t.Fatalf("Fallback() = %q, want %q", rules.Fallback(), tt.fallback)
			}
		})
	}
}

func TestNewReasonRulesRejectsInvalidRules(t *testing.T) {
	maxReason := strings.Repeat("a", 257)
	tests := []struct {
		name     string
		pattern  string
		fallback string
	}{
		{name: "invalid regex", pattern: "(", fallback: "source"},
		{name: "empty fallback", pattern: "", fallback: ""},
		{name: "fallback with space", pattern: "", fallback: "has space"},
		{name: "fallback with colon", pattern: "", fallback: "a:b"},
		{name: "fallback with newline", pattern: "", fallback: "line\n"},
		{name: "fallback too long", pattern: "", fallback: maxReason},
		{name: "fallback fails regex", pattern: "^ok$", fallback: "not-ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, err := NewReasonRules(tt.pattern, tt.fallback)
			if err == nil {
				t.Fatalf("NewReasonRules(%q, %q) = %+v, want error", tt.pattern, tt.fallback, rules)
			}
		})
	}
}

func TestReasonRulesResolve(t *testing.T) {
	maxReason := strings.Repeat("a", 256)
	overMaxReason := strings.Repeat("a", 257)
	tests := []struct {
		name      string
		pattern   string
		fallback  string
		candidate string
		want      string
	}{
		{name: "valid candidate passes through", pattern: "", fallback: "source", candidate: "abuse", want: "abuse"},
		{name: "space uses fallback", pattern: "", fallback: "source", candidate: "invalid reason", want: "source"},
		{name: "empty uses fallback", pattern: "", fallback: "source", candidate: "", want: "source"},
		{name: "colon uses fallback", pattern: "", fallback: "source", candidate: "a:b", want: "source"},
		{name: "max length passes through", pattern: "", fallback: "source", candidate: maxReason, want: maxReason},
		{name: "over max length uses fallback", pattern: "", fallback: "source", candidate: overMaxReason, want: "source"},
		{name: "regex match passes through", pattern: "^ok-[0-9]+$", fallback: "ok-0", candidate: "ok-123", want: "ok-123"},
		{name: "regex mismatch uses fallback", pattern: "^ok-[0-9]+$", fallback: "ok-0", candidate: "ok-abc", want: "ok-0"},
		{name: "regex must match whole candidate", pattern: "^ok-[0-9]+$", fallback: "ok-0", candidate: "ok-123 extra", want: "ok-0"},
		{name: "regex narrows accepted vocabulary", pattern: "^abuse$", fallback: "abuse", candidate: "spam", want: "abuse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, err := NewReasonRules(tt.pattern, tt.fallback)
			if err != nil {
				t.Fatalf("NewReasonRules(%q, %q) error = %v", tt.pattern, tt.fallback, err)
			}
			if got := rules.Resolve(tt.candidate); got != tt.want {
				t.Fatalf("Resolve(%q) = %q, want %q", tt.candidate, got, tt.want)
			}
		})
	}
}
