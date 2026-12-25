package policy_test

import (
	"strings"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

func TestFilterMacros(t *testing.T) {
	macros := map[string]string{
		"bad_bot":         `agent regex "^BadBot/[0-9]+$"`,
		"bad_path":        `uri prefix "/admin" or uri '/legacy'`,
		"combined":        `macro bad_bot and macro bad_path`,
		"nested-thing.v1": `not macro bad_bot or uri suffix ".php"`,
	}

	tests := []struct {
		name      string
		filter    string
		id        client.Identity
		wantAllow bool
	}{
		{
			name:      "combined macro true",
			filter:    `macro combined`,
			id:        client.Identity{URI: "/admin/users", UserAgent: "BadBot/12"},
			wantAllow: false,
		},
		{
			name:      "combined macro false on path",
			filter:    `macro combined`,
			id:        client.Identity{URI: "/other", UserAgent: "BadBot/12"},
			wantAllow: true,
		},
		{
			name:      "combined macro false on agent",
			filter:    `macro combined`,
			id:        client.Identity{URI: "/legacy/x", UserAgent: "Mozilla/5.0"},
			wantAllow: true,
		},
		{
			name:      "nested macro true because not bad bot",
			filter:    `macro nested-thing.v1`,
			id:        client.Identity{URI: "/plain", UserAgent: "human"},
			wantAllow: false,
		},
		{
			name:      "nested macro true because php suffix",
			filter:    `macro nested-thing.v1`,
			id:        client.Identity{URI: "/page.php", UserAgent: "BadBot/12"},
			wantAllow: false,
		},
		{
			name:      "nested macro false because bad bot and not php",
			filter:    `macro nested-thing.v1`,
			id:        client.Identity{URI: "/plain", UserAgent: "BadBot/12"},
			wantAllow: true,
		},
		{
			name:      "macro combined with boolean operators",
			filter:    `macro combined or (uri "/public" and not agent "BadBot/12")`,
			id:        client.Identity{URI: "/public", UserAgent: "human"},
			wantAllow: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program, err := policy.Compile(
				[]policy.Rule{denyPolicyRule("r", tt.filter, "macro-deny")},
				"",
				macros,
			)
			if err != nil {
				t.Fatalf("Compile() error = %v", err)
			}
			got := program.Evaluate(tt.id)
			if got.Allowed != tt.wantAllow {
				t.Fatalf("Evaluate() = %+v, want allowed=%v", got, tt.wantAllow)
			}
		})
	}
}

func TestFilterMacroErrors(t *testing.T) {
	tests := []struct {
		name        string
		rules       []policy.Rule
		macros      map[string]string
		wantContain string
	}{
		{
			name:        "unknown macro in rule",
			rules:       []policy.Rule{denyPolicyRule("r", `macro missing`, "why")},
			macros:      map[string]string{"x": `uri prefix "/"`},
			wantContain: `unknown macro "missing"`,
		},
		{
			name:        "unknown macro in macro definition",
			macros:      map[string]string{"x": `macro missing`},
			wantContain: `unknown macro "missing"`,
		},
		{
			name:        "self macro cycle",
			macros:      map[string]string{"x": `macro x`},
			wantContain: "macro cycle",
		},
		{
			name: "mutual macro cycle",
			macros: map[string]string{
				"x": `macro y`,
				"y": `macro x`,
			},
			wantContain: "macro cycle",
		},
		{
			name:        "empty macro name",
			macros:      map[string]string{"": `uri prefix "/"`},
			wantContain: "macro name must not be empty",
		},
		{
			name:        "invalid macro name character",
			macros:      map[string]string{"bad name": `uri prefix "/"`},
			wantContain: "must contain only letters, digits, _, -, or .",
		},
		{
			name:        "reserved macro name",
			macros:      map[string]string{"and": `uri prefix "/"`},
			wantContain: "reserved filter word",
		},
		{
			name:        "empty macro filter",
			macros:      map[string]string{"x": "  "},
			wantContain: "filter must not be empty",
		},
		{
			name:        "invalid macro filter syntax",
			macros:      map[string]string{"x": `uri prefix`},
			wantContain: "expected quoted string",
		},
		{
			name:        "invalid macro CIDR",
			macros:      map[string]string{"x": `src 999.0.0.0/8`},
			wantContain: "invalid CIDR",
		},
		{
			name:        "unused invalid macro still rejected",
			macros:      map[string]string{"unused": `uri regex "("`},
			wantContain: "invalid regex",
		},
		{
			name:        "macro invocation missing name",
			rules:       []policy.Rule{denyPolicyRule("r", `macro`, "why")},
			wantContain: "expected macro name after macro",
		},
		{
			name:        "macro invocation quoted name rejected",
			rules:       []policy.Rule{denyPolicyRule("r", `macro "x"`, "why")},
			macros:      map[string]string{"x": `uri prefix "/"`},
			wantContain: "expected macro name after macro",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := policy.Compile(tt.rules, "", tt.macros)
			if err == nil {
				t.Fatalf("Compile() error = nil, want containing %q", tt.wantContain)
			}
			if !strings.Contains(err.Error(), tt.wantContain) {
				t.Fatalf("Compile() error = %q, want containing %q", err, tt.wantContain)
			}
		})
	}
}
