package policy_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/policy"
)

func mustCompile(t *testing.T, rules []policy.Rule, reasonRegex string) *policy.Program {
	t.Helper()
	program, err := policy.Compile(rules, reasonRegex)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	return program
}

func allowRule(name, filter string, bandwidth int64) policy.Rule {
	return policy.Rule{
		Name:   name,
		Filter: filter,
		Allow:  &policy.AllowAction{Bandwidth: bandwidth},
	}
}

func denyRule(name, filter, reason string) policy.Rule {
	return policy.Rule{
		Name:   name,
		Filter: filter,
		Deny:   &policy.DenyAction{Reason: reason},
	}
}

func gotoRule(name, filter, target string) policy.Rule {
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
		req       policy.Request
		wantAllow bool
	}{
		{
			name:      "src ipv4 match",
			filter:    "src 203.0.113.0/24",
			req:       policy.Request{IP: netip.MustParseAddr("203.0.113.7")},
			wantAllow: false,
		},
		{
			name:      "src ipv4 miss",
			filter:    "src 203.0.113.0/24",
			req:       policy.Request{IP: netip.MustParseAddr("198.51.100.7")},
			wantAllow: true,
		},
		{
			name:      "src ipv6 match",
			filter:    "src 2001:db8::/32",
			req:       policy.Request{IP: netip.MustParseAddr("2001:db8:1::5")},
			wantAllow: false,
		},
		{
			name:      "src ipv6 miss",
			filter:    "src 2001:db8::/32",
			req:       policy.Request{IP: netip.MustParseAddr("2001:db9::5")},
			wantAllow: true,
		},
		{
			name:      "src ipv4-mapped matches ipv4 prefix",
			filter:    "src 203.0.113.0/24",
			req:       policy.Request{IP: netip.MustParseAddr("::ffff:203.0.113.5")},
			wantAllow: false,
		},
		{
			name:      "src invalid ip does not match",
			filter:    "src 203.0.113.0/24",
			req:       policy.Request{},
			wantAllow: true,
		},
		{
			name:      "uri prefix match",
			filter:    `uri prefix "/admin"`,
			req:       policy.Request{URI: "/admin/users"},
			wantAllow: false,
		},
		{
			name:      "uri suffix match",
			filter:    `uri suffix ".php"`,
			req:       policy.Request{URI: "/index.php"},
			wantAllow: false,
		},
		{
			name:      "uri keyword match",
			filter:    `uri keyword "/secret/"`,
			req:       policy.Request{URI: "/a/secret/b"},
			wantAllow: false,
		},
		{
			name:      "uri regex unanchored",
			filter:    `uri regex "admin[0-9]+"`,
			req:       policy.Request{URI: "/x/admin42/y"},
			wantAllow: false,
		},
		{
			name:      "uri ops are case-sensitive",
			filter:    `uri prefix "/Admin"`,
			req:       policy.Request{URI: "/admin"},
			wantAllow: true,
		},
		{
			name:      "agent prefix match",
			filter:    `agent prefix "BadBot/"`,
			req:       policy.Request{Agent: "BadBot/1.0"},
			wantAllow: false,
		},
		{
			name:      "agent suffix match",
			filter:    `agent suffix "Crawler"`,
			req:       policy.Request{Agent: "ExampleCrawler"},
			wantAllow: false,
		},
		{
			name:      "agent keyword match",
			filter:    `agent keyword "bot"`,
			req:       policy.Request{Agent: "some-bot-agent"},
			wantAllow: false,
		},
		{
			name:      "agent regex match",
			filter:    `agent regex "^BadBot/[0-9]+$"`,
			req:       policy.Request{Agent: "BadBot/12"},
			wantAllow: false,
		},
		{
			name:      "agent ops are case-sensitive",
			filter:    `agent keyword "BOT"`,
			req:       policy.Request{Agent: "bot"},
			wantAllow: true,
		},
		{
			name:      "empty uri does not match prefix",
			filter:    `uri prefix "/"`,
			req:       policy.Request{},
			wantAllow: true,
		},
		{
			name:      "anchored regex match",
			filter:    `uri regex "^/a$"`,
			req:       policy.Request{URI: "/a"},
			wantAllow: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program := mustCompile(t, []policy.Rule{
				denyRule("r", tt.filter, "matched"),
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
	program := mustCompile(t, []policy.Rule{denyRule("r", filter, "matched")}, "")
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
		if got := program.Evaluate(policy.Request{URI: tt.uri}); got.Allowed != tt.wantAllow {
			t.Errorf("URI %q: allowed = %v, want %v", tt.uri, got.Allowed, tt.wantAllow)
		}
	}

	// Parentheses override: (prefix /a or prefix /b) and suffix .js
	filter = `(uri prefix "/a" or uri prefix "/b") and uri suffix ".js"`
	program = mustCompile(t, []policy.Rule{denyRule("r", filter, "matched")}, "")
	for _, tt := range []struct {
		uri       string
		wantAllow bool
	}{
		{uri: "/a/file.js", wantAllow: false},
		{uri: "/a/file.txt", wantAllow: true},
		{uri: "/b/file.js", wantAllow: false},
		{uri: "/c/file.js", wantAllow: true},
	} {
		if got := program.Evaluate(policy.Request{URI: tt.uri}); got.Allowed != tt.wantAllow {
			t.Errorf("URI %q: allowed = %v, want %v", tt.uri, got.Allowed, tt.wantAllow)
		}
	}

	// not binds tighter than and.
	filter = `not uri prefix "/a" and uri suffix ".js"`
	program = mustCompile(t, []policy.Rule{denyRule("r", filter, "matched")}, "")
	for _, tt := range []struct {
		uri       string
		wantAllow bool
	}{
		{uri: "/b/file.js", wantAllow: false},
		{uri: "/a/file.js", wantAllow: true},
		{uri: "/b/file.txt", wantAllow: true},
	} {
		if got := program.Evaluate(policy.Request{URI: tt.uri}); got.Allowed != tt.wantAllow {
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
			program := mustCompile(t, []policy.Rule{denyRule("r", tt.filter, "matched")}, "")
			got := program.Evaluate(policy.Request{URI: tt.uri})
			matched := !got.Allowed
			if matched != tt.match {
				t.Fatalf("filter %q on %q matched = %v, want %v", tt.filter, tt.uri, matched, tt.match)
			}
		})
	}
}

func TestRuleOrderingActionsAndDefaultAllow(t *testing.T) {
	program := mustCompile(t, []policy.Rule{
		denyRule("first-deny", `uri prefix "/deny"`, "first"),
		allowRule("allow-limited", `uri prefix "/media/"`, 102400),
		allowRule("allow-unlimited", `uri prefix "/"`, 0),
		denyRule("never", `uri prefix "/"`, "never"),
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
			got := program.Evaluate(policy.Request{URI: tt.uri})
			if got.Allowed != tt.wantAllow || got.Bandwidth != tt.wantBW || got.RejectReason != tt.wantReason {
				t.Fatalf("Evaluate() = %+v, want allowed=%v bandwidth=%d reason=%q",
					got, tt.wantAllow, tt.wantBW, tt.wantReason)
			}
		})
	}

	// Filter false advances to next rule; falling off end allows.
	program = mustCompile(t, []policy.Rule{
		denyRule("a", `uri prefix "/a"`, "a"),
		denyRule("b", `uri prefix "/b"`, "b"),
	}, "")
	if got := program.Evaluate(policy.Request{URI: "/c"}); !got.Allowed {
		t.Fatalf("fall-off-end = %+v, want default allow", got)
	}

	// Empty policy and nil program allow.
	if got := mustCompile(t, nil, "").Evaluate(policy.Request{}); !got.Allowed {
		t.Fatalf("empty policy = %+v, want allow", got)
	}
	var nilProgram *policy.Program
	if got := nilProgram.Evaluate(policy.Request{}); !got.Allowed {
		t.Fatalf("nil policy = %+v, want allow", got)
	}
}

func TestGotoEvaluatesTargetFilterAndFallsThrough(t *testing.T) {
	program := mustCompile(t, []policy.Rule{
		gotoRule("start", `uri prefix "/go"`, "target"),
		denyRule("skipped-on-goto", `uri prefix "/"`, "skipped"),
		denyRule("target", `uri suffix "/deny"`, "target-deny"),
		allowRule("after-target", `uri suffix "/allow"`, 2048),
		denyRule("fallback", `uri prefix "/"`, "fallback-deny"),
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
			got := program.Evaluate(policy.Request{URI: tt.uri})
			if got.Allowed != tt.wantAllow || got.Bandwidth != tt.wantBW || got.RejectReason != tt.wantReason {
				t.Fatalf("Evaluate() = %+v, want allowed=%v bandwidth=%d reason=%q",
					got, tt.wantAllow, tt.wantBW, tt.wantReason)
			}
		})
	}

	// Multi-hop goto chain.
	program = mustCompile(t, []policy.Rule{
		gotoRule("one", `uri prefix "/x"`, "two"),
		denyRule("intermediate", `uri prefix "/"`, "intermediate"),
		gotoRule("two", `uri prefix "/x"`, "three"),
		denyRule("three", `uri prefix "/x"`, "chain-deny"),
	}, "")
	if got := program.Evaluate(policy.Request{URI: "/x"}); got.Allowed || got.RejectReason != "chain-deny" {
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
			wantErr: "duplicate rule name",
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
				Allow:  &policy.AllowAction{Bandwidth: -1},
			}},
			wantErr: "bandwidth must not be negative",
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
			name:    "cidr as quoted string still accepted",
			rules:   []policy.Rule{{Name: "a", Filter: `src "203.0.113.0/24"`, Allow: &policy.AllowAction{}}},
			wantErr: "",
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
			_, err := policy.Compile(tt.rules, tt.reasonRegex)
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
		denyRule("d", `uri prefix "/deny"`, "dsl-blocked"),
	}, `^dsl-[a-z0-9-]+$`)
	got := program.Evaluate(policy.Request{URI: "/deny"})
	if got.Allowed || got.RejectReason != "dsl-blocked" {
		t.Fatalf("Evaluate() = %+v, want deny dsl-blocked", got)
	}
}
