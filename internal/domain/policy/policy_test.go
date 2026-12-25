package policy_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

func mustCompile(t *testing.T, rules []policy.Rule, reasonRegex string) *policy.Compiled {
	t.Helper()
	program, err := policy.Compile(rules, reasonRegex, nil)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	return program
}

func int64Ptr(v int64) *int64 { return &v }

func allowPolicyRule(name, filter string, bandwidth int64) policy.Rule {
	var limit *int64
	if bandwidth != 0 {
		limit = int64Ptr(bandwidth)
	}
	return policy.Rule{
		Name:   name,
		Filter: filter,
		Allow:  &policy.AllowAction{Bandwidth: limit},
	}
}

func denyPolicyRule(name, filter, reason string) policy.Rule {
	return policy.Rule{
		Name:   name,
		Filter: filter,
		Deny:   &policy.DenyAction{Reason: reason},
	}
}

func gotoPolicyRule(name, filter, target string) policy.Rule {
	return policy.Rule{
		Name:   name,
		Filter: filter,
		Goto:   &policy.GotoAction{Rule: target},
	}
}

func TestFilterPredicates(t *testing.T) {
	tests := []struct {
		name      string
		filter    string
		req       client.Identity
		wantAllow bool
	}{
		{
			name:      "src ipv4 match",
			filter:    "src 203.0.113.0/24",
			req:       client.Identity{IP: netip.MustParseAddr("203.0.113.7")},
			wantAllow: false,
		},
		{
			name:      "src ipv4 miss",
			filter:    "src 203.0.113.0/24",
			req:       client.Identity{IP: netip.MustParseAddr("198.51.100.7")},
			wantAllow: true,
		},
		{
			name:      "src ipv6 match",
			filter:    "src 2001:db8::/32",
			req:       client.Identity{IP: netip.MustParseAddr("2001:db8:1::5")},
			wantAllow: false,
		},
		{
			name:      "src ipv6 miss",
			filter:    "src 2001:db8::/32",
			req:       client.Identity{IP: netip.MustParseAddr("2001:db9::5")},
			wantAllow: true,
		},
		{
			name:      "src ipv4-mapped matches ipv4 prefix",
			filter:    "src 203.0.113.0/24",
			req:       client.Identity{IP: netip.MustParseAddr("::ffff:203.0.113.5")},
			wantAllow: false,
		},
		{
			name:      "src invalid ip does not match",
			filter:    "src 203.0.113.0/24",
			req:       client.Identity{},
			wantAllow: true,
		},
		{
			name:      "uri prefix match",
			filter:    `uri prefix "/admin"`,
			req:       client.Identity{URI: "/admin/users"},
			wantAllow: false,
		},
		{
			name:      "uri exact match double quoted",
			filter:    `uri "/admin/users"`,
			req:       client.Identity{URI: "/admin/users"},
			wantAllow: false,
		},
		{
			name:      "uri exact match single quoted",
			filter:    `uri '/admin/users'`,
			req:       client.Identity{URI: "/admin/users"},
			wantAllow: false,
		},
		{
			name:      "uri exact match is not prefix",
			filter:    `uri "/admin"`,
			req:       client.Identity{URI: "/admin/users"},
			wantAllow: true,
		},
		{
			name:      "uri exact match is case-sensitive",
			filter:    `uri "/Admin"`,
			req:       client.Identity{URI: "/admin"},
			wantAllow: true,
		},
		{
			name:      "uri exact empty matches missing header",
			filter:    `uri ""`,
			req:       client.Identity{},
			wantAllow: false,
		},
		{
			name:      "uri suffix match",
			filter:    `uri suffix ".php"`,
			req:       client.Identity{URI: "/index.php"},
			wantAllow: false,
		},
		{
			name:      "uri keyword match",
			filter:    `uri keyword "/secret/"`,
			req:       client.Identity{URI: "/a/secret/b"},
			wantAllow: false,
		},
		{
			name:      "uri regex unanchored",
			filter:    `uri regex "admin[0-9]+"`,
			req:       client.Identity{URI: "/x/admin42/y"},
			wantAllow: false,
		},
		{
			name:      "uri ops are case-sensitive",
			filter:    `uri prefix "/Admin"`,
			req:       client.Identity{URI: "/admin"},
			wantAllow: true,
		},
		{
			name:      "agent prefix match",
			filter:    `agent prefix "BadBot/"`,
			req:       client.Identity{UserAgent: "BadBot/1.0"},
			wantAllow: false,
		},
		{
			name:      "agent exact match",
			filter:    `agent "BadBot/1.0"`,
			req:       client.Identity{UserAgent: "BadBot/1.0"},
			wantAllow: false,
		},
		{
			name:      "agent exact match single quoted",
			filter:    `agent 'BadBot/1.0'`,
			req:       client.Identity{UserAgent: "BadBot/1.0"},
			wantAllow: false,
		},
		{
			name:      "agent exact match is not keyword",
			filter:    `agent "BadBot"`,
			req:       client.Identity{UserAgent: "BadBot/1.0"},
			wantAllow: true,
		},
		{
			name:      "agent exact match is case-sensitive",
			filter:    `agent "badbot/1.0"`,
			req:       client.Identity{UserAgent: "BadBot/1.0"},
			wantAllow: true,
		},
		{
			name:      "agent exact empty matches missing header",
			filter:    `agent ""`,
			req:       client.Identity{},
			wantAllow: false,
		},
		{
			name:      "agent suffix match",
			filter:    `agent suffix "Crawler"`,
			req:       client.Identity{UserAgent: "ExampleCrawler"},
			wantAllow: false,
		},
		{
			name:      "agent keyword match",
			filter:    `agent keyword "bot"`,
			req:       client.Identity{UserAgent: "some-bot-agent"},
			wantAllow: false,
		},
		{
			name:      "agent regex match",
			filter:    `agent regex "^BadBot/[0-9]+$"`,
			req:       client.Identity{UserAgent: "BadBot/12"},
			wantAllow: false,
		},
		{
			name:      "agent ops are case-sensitive",
			filter:    `agent keyword "BOT"`,
			req:       client.Identity{UserAgent: "bot"},
			wantAllow: true,
		},
		{
			name:      "empty uri does not match prefix",
			filter:    `uri prefix "/"`,
			req:       client.Identity{},
			wantAllow: true,
		},
		{
			name:      "anchored regex match",
			filter:    `uri regex "^/a$"`,
			req:       client.Identity{URI: "/a"},
			wantAllow: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program := mustCompile(t, []policy.Rule{
				denyPolicyRule("r", tt.filter, "matched"),
			}, "")
			got := program.Evaluate(tt.req)
			if got.Allowed != tt.wantAllow {
				t.Fatalf("Evaluate(%+v) allowed = %v, want %v", tt.req, got.Allowed, tt.wantAllow)
			}
		})
	}
}

func TestBooleanOperatorPrecedenceAndParentheses(t *testing.T) {
	// and binds tighter than or: (uri prefix "/a") or (uri prefix "/b" and uri suffix ".js")
	filter := `uri prefix "/a" or uri prefix "/b" and uri suffix ".js"`
	program := mustCompile(t, []policy.Rule{denyPolicyRule("r", filter, "matched")}, "")
	tests := []struct {
		uri       string
		wantAllow bool
	}{
		{uri: "/a/anything.txt", wantAllow: false},
		{uri: "/b/file.js", wantAllow: false},
		{uri: "/b/file.txt", wantAllow: true},
		{uri: "/c/file.js", wantAllow: true},
	}
	for _, tt := range tests {
		if got := program.Evaluate(client.Identity{URI: tt.uri}); got.Allowed != tt.wantAllow {
			t.Errorf("URI %q: allowed = %v, want %v", tt.uri, got.Allowed, tt.wantAllow)
		}
	}

	// Parentheses override: (prefix /a or prefix /b) and suffix .js
	filter = `(uri prefix "/a" or uri prefix "/b") and uri suffix ".js"`
	program = mustCompile(t, []policy.Rule{denyPolicyRule("r", filter, "matched")}, "")
	for _, tt := range []struct {
		uri       string
		wantAllow bool
	}{
		{uri: "/a/file.js", wantAllow: false},
		{uri: "/a/file.txt", wantAllow: true},
		{uri: "/b/file.js", wantAllow: false},
		{uri: "/c/file.js", wantAllow: true},
	} {
		if got := program.Evaluate(client.Identity{URI: tt.uri}); got.Allowed != tt.wantAllow {
			t.Errorf("URI %q: allowed = %v, want %v", tt.uri, got.Allowed, tt.wantAllow)
		}
	}

	// not binds tighter than and.
	filter = `not uri prefix "/a" and uri suffix ".js"`
	program = mustCompile(t, []policy.Rule{denyPolicyRule("r", filter, "matched")}, "")
	for _, tt := range []struct {
		uri       string
		wantAllow bool
	}{
		{uri: "/b/file.js", wantAllow: false},
		{uri: "/a/file.js", wantAllow: true},
		{uri: "/b/file.txt", wantAllow: true},
	} {
		if got := program.Evaluate(client.Identity{URI: tt.uri}); got.Allowed != tt.wantAllow {
			t.Errorf("URI %q: allowed = %v, want %v", tt.uri, got.Allowed, tt.wantAllow)
		}
	}
}

func TestQuotedStringEscapes(t *testing.T) {
	tests := []struct {
		name   string
		filter string
		uri    string
		match  bool
	}{
		{
			name:   "single quoted doubled quote",
			filter: `uri keyword 'it''s'`,
			uri:    "/x/it's/y",
			match:  true,
		},
		{
			name:   "single quoted backslash literal",
			filter: `uri keyword 'a\b'`,
			uri:    `a\b`,
			match:  true,
		},
		{
			name:   "double quoted escaped quote",
			filter: `uri keyword "a\"b"`,
			uri:    `a"b`,
			match:  true,
		},
		{
			name:   "double quoted escaped backslash",
			filter: `uri keyword "a\\b"`,
			uri:    `a\b`,
			match:  true,
		},
		{
			name:   "double quoted newline escape",
			filter: `uri keyword "a\nb"`,
			uri:    "a\nb",
			match:  true,
		},
		{
			name:   "double quoted tab escape",
			filter: `uri keyword "a\tb"`,
			uri:    "a\tb",
			match:  true,
		},
		{
			name:   "double quoted cr escape",
			filter: `uri keyword "a\rb"`,
			uri:    "a\rb",
			match:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program := mustCompile(t, []policy.Rule{denyPolicyRule("r", tt.filter, "matched")}, "")
			got := program.Evaluate(client.Identity{URI: tt.uri})
			matched := !got.Allowed
			if matched != tt.match {
				t.Fatalf("filter %q on %q matched = %v, want %v", tt.filter, tt.uri, matched, tt.match)
			}
		})
	}
}

func TestRuleOrderingActionsAndDefaultAllow(t *testing.T) {
	program := mustCompile(t, []policy.Rule{
		denyPolicyRule("first-deny", `uri prefix "/deny"`, "first"),
		allowPolicyRule("allow-limited", `uri prefix "/media/"`, 102400),
		allowPolicyRule("allow-unlimited", `uri prefix "/"`, 0),
		denyPolicyRule("never", `uri prefix "/"`, "never"),
	}, "")
	tests := []struct {
		name       string
		uri        string
		wantAllow  bool
		wantBW     int64
		wantReason string
	}{
		{name: "first deny wins", uri: "/deny/x", wantAllow: false, wantReason: "first"},
		{name: "allow with bandwidth", uri: "/media/x", wantAllow: true, wantBW: 102400},
		{name: "first allow supplies bandwidth", uri: "/media/x", wantAllow: true, wantBW: 102400},
		{name: "allow without bandwidth", uri: "/other", wantAllow: true, wantBW: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := program.Evaluate(client.Identity{URI: tt.uri})
			if got.Allowed != tt.wantAllow || got.BandwidthLimit != tt.wantBW || got.RejectReason != tt.wantReason {
				t.Fatalf("Evaluate() = %+v, want allowed=%v bandwidthLimit=%d reason=%q",
					got, tt.wantAllow, tt.wantBW, tt.wantReason)
			}
		})
	}

	// Filter false advances to next rule; falling off end allows.
	program = mustCompile(t, []policy.Rule{
		denyPolicyRule("a", `uri prefix "/a"`, "a"),
		denyPolicyRule("b", `uri prefix "/b"`, "b"),
	}, "")
	if got := program.Evaluate(client.Identity{URI: "/c"}); !got.Allowed {
		t.Fatalf("fall-off-end = %+v, want default allow", got)
	}

	// Empty policy and nil program allow.
	if got := mustCompile(t, nil, "").Evaluate(client.Identity{}); !got.Allowed {
		t.Fatalf("empty policy = %+v, want allow", got)
	}
	var nilProgram *policy.Compiled
	if got := nilProgram.Evaluate(client.Identity{}); !got.Allowed {
		t.Fatalf("nil policy = %+v, want allow", got)
	}
}

func TestGotoEvaluatesTargetFilterAndFallsThrough(t *testing.T) {
	program := mustCompile(t, []policy.Rule{
		gotoPolicyRule("start", `uri prefix "/go"`, "target"),
		denyPolicyRule("skipped-on-goto", `uri prefix "/"`, "skipped"),
		denyPolicyRule("target", `uri suffix "/deny"`, "target-deny"),
		allowPolicyRule("after-target", `uri suffix "/allow"`, 2048),
		denyPolicyRule("fallback", `uri prefix "/"`, "fallback-deny"),
	}, "")
	tests := []struct {
		name       string
		uri        string
		wantAllow  bool
		wantBW     int64
		wantReason string
	}{
		{name: "goto target filter true denies", uri: "/go/deny", wantAllow: false, wantReason: "target-deny"},
		{name: "goto target filter false continues after target", uri: "/go/allow", wantAllow: true, wantBW: 2048},
		{name: "goto target false and later rule false", uri: "/go/other", wantAllow: false, wantReason: "fallback-deny"},
		{name: "start filter false uses next rule", uri: "/other", wantAllow: false, wantReason: "skipped"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := program.Evaluate(client.Identity{URI: tt.uri})
			if got.Allowed != tt.wantAllow || got.BandwidthLimit != tt.wantBW || got.RejectReason != tt.wantReason {
				t.Fatalf("Evaluate() = %+v, want allowed=%v bandwidthLimit=%d reason=%q",
					got, tt.wantAllow, tt.wantBW, tt.wantReason)
			}
		})
	}

	// Multi-hop goto chain.
	program = mustCompile(t, []policy.Rule{
		gotoPolicyRule("one", `uri prefix "/x"`, "two"),
		denyPolicyRule("intermediate", `uri prefix "/"`, "intermediate"),
		gotoPolicyRule("two", `uri prefix "/x"`, "three"),
		denyPolicyRule("three", `uri prefix "/x"`, "chain-deny"),
	}, "")
	if got := program.Evaluate(client.Identity{URI: "/x"}); got.Allowed || got.RejectReason != "chain-deny" {
		t.Fatalf("multi-hop goto = %+v, want deny chain-deny", got)
	}
}

func TestCompileErrors(t *testing.T) {
	validAllow := policy.Rule{Name: "a", Filter: `uri prefix "/"`, Allow: &policy.AllowAction{}}
	validDeny := policy.Rule{Name: "d", Filter: `uri prefix "/"`, Deny: &policy.DenyAction{Reason: "why"}}
	validGoto := policy.Rule{Name: "g", Filter: `uri prefix "/"`, Goto: &policy.GotoAction{Rule: "d"}}

	tests := []struct {
		name        string
		rules       []policy.Rule
		reasonRegex string
		wantErr     string
	}{
		{
			name:    "empty name",
			rules:   []policy.Rule{{Name: " ", Filter: `uri prefix "/"`, Allow: &policy.AllowAction{}}},
			wantErr: "name must not be empty",
		},
		{
			name:    "duplicate name",
			rules:   []policy.Rule{validAllow, validAllow},
			wantErr: "duplicate Policy rule name",
		},
		{
			name:    "no action",
			rules:   []policy.Rule{{Name: "a", Filter: `uri prefix "/"`}},
			wantErr: "exactly one of allow, deny, or goto",
		},
		{
			name: "multiple actions",
			rules: []policy.Rule{{
				Name:   "a",
				Filter: `uri prefix "/"`,
				Allow:  &policy.AllowAction{},
				Deny:   &policy.DenyAction{Reason: "why"},
			}},
			wantErr: "exactly one of allow, deny, or goto",
		},
		{
			name: "negative bandwidth",
			rules: []policy.Rule{{
				Name:   "a",
				Filter: `uri prefix "/"`,
				Allow:  &policy.AllowAction{Bandwidth: int64Ptr(-1)},
			}},
			wantErr: "allow.bandwidth must be positive",
		},
		{
			name: "invalid deny reason empty",
			rules: []policy.Rule{{
				Name:   "d",
				Filter: `uri prefix "/"`,
				Deny:   &policy.DenyAction{Reason: ""},
			}},
			wantErr: "invalid deny.reason",
		},
		{
			name: "invalid deny reason colon",
			rules: []policy.Rule{{
				Name:   "d",
				Filter: `uri prefix "/"`,
				Deny:   &policy.DenyAction{Reason: "a:b"},
			}},
			wantErr: "invalid deny.reason",
		},
		{
			name: "invalid deny reason too long",
			rules: []policy.Rule{{
				Name:   "d",
				Filter: `uri prefix "/"`,
				Deny:   &policy.DenyAction{Reason: strings.Repeat("a", 257)},
			}},
			wantErr: "invalid deny.reason",
		},
		{
			name:        "deny reason does not match policy reason regex",
			rules:       []policy.Rule{validDeny},
			reasonRegex: `^dsl-`,
			wantErr:     "does not match policy.reason_regex",
		},
		{
			name:        "invalid policy reason regex",
			rules:       []policy.Rule{validDeny},
			reasonRegex: `(`,
			wantErr:     "policy.reason_regex",
		},
		{
			name: "goto empty target",
			rules: []policy.Rule{{
				Name:   "g",
				Filter: `uri prefix "/"`,
				Goto:   &policy.GotoAction{Rule: " "},
			}},
			wantErr: "goto.rule must not be empty",
		},
		{
			name:    "goto missing target",
			rules:   []policy.Rule{validGoto},
			wantErr: "does not exist",
		},
		{
			name: "goto self cycle",
			rules: []policy.Rule{{
				Name:   "g",
				Filter: `uri prefix "/"`,
				Goto:   &policy.GotoAction{Rule: "g"},
			}},
			wantErr: "goto cycle",
		},
		{
			name: "goto two-rule cycle",
			rules: []policy.Rule{
				{Name: "a", Filter: `uri prefix "/"`, Goto: &policy.GotoAction{Rule: "b"}},
				{Name: "b", Filter: `uri prefix "/"`, Goto: &policy.GotoAction{Rule: "a"}},
			},
			wantErr: "goto cycle",
		},
		{
			name: "goto fallthrough cycle",
			rules: []policy.Rule{
				denyPolicyRule("a", `uri prefix "/never"`, "a-deny"),
				gotoPolicyRule("b", `uri prefix "/x"`, "a"),
				denyPolicyRule("c", `uri prefix "/x"`, "c-deny"),
			},
			wantErr: "goto cycle",
		},
		{
			name: "goto backward target rejected",
			rules: []policy.Rule{
				denyPolicyRule("a", `uri prefix "/never"`, "a-deny"),
				gotoPolicyRule("b", `uri prefix "/x"`, "a"),
			},
			wantErr: "goto cycle",
		},
		{
			name:    "empty filter",
			rules:   []policy.Rule{{Name: "a", Filter: "  ", Allow: &policy.AllowAction{}}},
			wantErr: "filter must not be empty",
		},
		{
			name:    "invalid filter syntax trailing token",
			rules:   []policy.Rule{{Name: "a", Filter: `uri prefix "/" uri suffix "x"`, Allow: &policy.AllowAction{}}},
			wantErr: "unexpected",
		},
		{
			name:    "unterminated single quote",
			rules:   []policy.Rule{{Name: "a", Filter: `uri prefix 'abc`, Allow: &policy.AllowAction{}}},
			wantErr: "unterminated single-quoted string",
		},
		{
			name:    "unterminated double quote",
			rules:   []policy.Rule{{Name: "a", Filter: `uri prefix "abc`, Allow: &policy.AllowAction{}}},
			wantErr: "unterminated double-quoted string",
		},
		{
			name:    "invalid double quote escape",
			rules:   []policy.Rule{{Name: "a", Filter: `uri prefix "a\q"`, Allow: &policy.AllowAction{}}},
			wantErr: "invalid escape",
		},
		{
			name:    "invalid cidr",
			rules:   []policy.Rule{{Name: "a", Filter: `src 999.0.0.0/8`, Allow: &policy.AllowAction{}}},
			wantErr: "invalid CIDR",
		},
		{
			name:    "cidr must not be quoted",
			rules:   []policy.Rule{{Name: "a", Filter: `src "203.0.113.0/24"`, Allow: &policy.AllowAction{}}},
			wantErr: "expected CIDR",
		},
		{
			name:    "invalid regex",
			rules:   []policy.Rule{{Name: "a", Filter: `uri regex "("`, Allow: &policy.AllowAction{}}},
			wantErr: "invalid regex",
		},
		{
			name:    "unsupported string operator",
			rules:   []policy.Rule{{Name: "a", Filter: `uri contains "x"`, Allow: &policy.AllowAction{}}},
			wantErr: "unsupported string operator",
		},
		{
			name:    "missing string literal",
			rules:   []policy.Rule{{Name: "a", Filter: `uri prefix`, Allow: &policy.AllowAction{}}},
			wantErr: "expected quoted string",
		},
		{
			name:    "unmatched open paren",
			rules:   []policy.Rule{{Name: "a", Filter: `(uri prefix "/"`, Allow: &policy.AllowAction{}}},
			wantErr: "expected ')'",
		},
		{
			name:    "unknown field",
			rules:   []policy.Rule{{Name: "a", Filter: `url prefix "/"`, Allow: &policy.AllowAction{}}},
			wantErr: "unexpected word",
		},
		{
			name:    "boolean literal not supported",
			rules:   []policy.Rule{{Name: "a", Filter: `true`, Allow: &policy.AllowAction{}}},
			wantErr: "unexpected word",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := policy.Compile(tt.rules, tt.reasonRegex, nil)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Compile() error = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Compile() error = nil, want containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Compile() error = %q, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestPolicyReasonRegexAcceptsMatchingDenyReason(t *testing.T) {
	program := mustCompile(t, []policy.Rule{
		denyPolicyRule("d", `uri prefix "/deny"`, "dsl-blocked"),
	}, `^dsl-[a-z0-9-]+$`)
	got := program.Evaluate(client.Identity{URI: "/deny"})
	if got.Allowed || got.RejectReason != "dsl-blocked" {
		t.Fatalf("Evaluate() = %+v, want deny dsl-blocked", got)
	}
}
