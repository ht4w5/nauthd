package policy_test

import (
	"reflect"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

func TestEvaluateDetailedOutcomesAndMatches(t *testing.T) {
	program := mustCompile(t, []policy.Rule{
		denyPolicyRule("deny-admin", `uri prefix "/admin"`, "dsl-admin-denied"),
		allowPolicyRule("throttle-media", `uri prefix "/media/"`, 102400),
		allowPolicyRule("allow-unlimited", `uri prefix "/open/"`, 0),
		gotoPolicyRule("route-legacy", `uri prefix "/legacy/"`, "legacy-deny"),
		denyPolicyRule("legacy-deny", `uri prefix "/legacy/" and agent keyword "bad-legacy"`, "dsl-legacy-denied"),
		allowPolicyRule("legacy-after", `uri prefix "/legacy/"`, 777),
	}, "")

	tests := []struct {
		name        string
		identity    client.Identity
		wantAllowed bool
		wantBW      int64
		wantReason  string
		wantOutcome policy.Outcome
		wantMatches []policy.RuleMatch
	}{
		{
			name:        "deny action",
			identity:    client.Identity{URI: "/admin/users"},
			wantOutcome: policy.OutcomeDeny,
			wantReason:  "dsl-admin-denied",
			wantMatches: []policy.RuleMatch{{Rule: "deny-admin", Action: policy.ActionDeny}},
		},
		{
			name:        "allow action with bandwidth",
			identity:    client.Identity{URI: "/media/video"},
			wantAllowed: true,
			wantBW:      102400,
			wantOutcome: policy.OutcomeAllow,
			wantMatches: []policy.RuleMatch{{Rule: "throttle-media", Action: policy.ActionAllow}},
		},
		{
			name:        "allow action without bandwidth",
			identity:    client.Identity{URI: "/open/page"},
			wantAllowed: true,
			wantOutcome: policy.OutcomeAllow,
			wantMatches: []policy.RuleMatch{{Rule: "allow-unlimited", Action: policy.ActionAllow}},
		},
		{
			name:        "fall off end default allow",
			identity:    client.Identity{URI: "/nothing"},
			wantAllowed: true,
			wantOutcome: policy.OutcomeDefaultAllow,
		},
		{
			name:        "goto target filter true",
			identity:    client.Identity{URI: "/legacy/page", UserAgent: "bad-legacy"},
			wantOutcome: policy.OutcomeDeny,
			wantReason:  "dsl-legacy-denied",
			wantMatches: []policy.RuleMatch{
				{Rule: "route-legacy", Action: policy.ActionGoto},
				{Rule: "legacy-deny", Action: policy.ActionDeny},
			},
		},
		{
			name:        "goto target filter false falls through after target",
			identity:    client.Identity{URI: "/legacy/page", UserAgent: "normal"},
			wantAllowed: true,
			wantBW:      777,
			wantOutcome: policy.OutcomeAllow,
			wantMatches: []policy.RuleMatch{
				{Rule: "route-legacy", Action: policy.ActionGoto},
				{Rule: "legacy-after", Action: policy.ActionAllow},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := program.EvaluateDetailed(tt.identity)
			if got.Decision.Allowed != tt.wantAllowed ||
				got.Decision.BandwidthLimit != tt.wantBW ||
				got.Decision.RejectReason != tt.wantReason {
				t.Fatalf("EvaluateDetailed() Decision = %+v, want allowed=%v bw=%d reason=%q",
					got.Decision, tt.wantAllowed, tt.wantBW, tt.wantReason)
			}
			if got.Outcome != tt.wantOutcome {
				t.Fatalf("EvaluateDetailed() Outcome = %q, want %q", got.Outcome, tt.wantOutcome)
			}
			if !reflect.DeepEqual(got.Matches, tt.wantMatches) {
				t.Fatalf("EvaluateDetailed() Matches = %+v, want %+v", got.Matches, tt.wantMatches)
			}
		})
	}
}

func TestEvaluateDetailedNilAndEmptyPolicy(t *testing.T) {
	for _, tt := range []struct {
		name     string
		program  *policy.Compiled
		identity client.Identity
	}{
		{name: "nil program", program: nil, identity: client.Identity{URI: "/admin"}},
		{name: "empty program", program: mustCompile(t, nil, ""), identity: client.Identity{URI: "/admin"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.program.EvaluateDetailed(tt.identity)
			if !got.Decision.Allowed || got.Decision.BandwidthLimit != 0 || got.Decision.RejectReason != "" {
				t.Fatalf("EvaluateDetailed() Decision = %+v, want allow", got.Decision)
			}
			if got.Outcome != policy.OutcomeDefaultAllow {
				t.Fatalf("EvaluateDetailed() Outcome = %q, want %q", got.Outcome, policy.OutcomeDefaultAllow)
			}
			if len(got.Matches) != 0 {
				t.Fatalf("EvaluateDetailed() Matches = %+v, want empty", got.Matches)
			}
		})
	}
}

func TestCompiledInspectionAccessorsAreImmutableCopies(t *testing.T) {
	bw := int64(2048)
	macros := map[string]string{
		"blocked": `uri prefix "/blocked/"`,
		"agents":  `agent keyword "Bot"`,
	}
	input := []policy.Rule{
		{Name: "deny-blocked", Filter: `macro blocked`, Deny: &policy.DenyAction{Reason: "dsl-blocked"}},
		{Name: "allow-media", Filter: `uri prefix "/media/"`, Allow: &policy.AllowAction{Bandwidth: &bw}},
		{Name: "route-legacy", Filter: `uri prefix "/legacy/"`, Goto: &policy.GotoAction{Rule: "allow-open"}},
		{Name: "allow-open", Filter: `uri prefix "/open/"`, Allow: &policy.AllowAction{}},
	}
	program, err := policy.Compile(input, `^dsl-[a-z-]+$`, macros)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	gotRules := program.Rules()
	if len(gotRules) != len(input) {
		t.Fatalf("Rules() len = %d, want %d", len(gotRules), len(input))
	}
	for i, want := range input {
		if got := gotRules[i]; got.Name != want.Name || got.Filter != want.Filter {
			t.Fatalf("Rules()[%d] = %+v, want name=%q filter=%q", i, got, want.Name, want.Filter)
		}
	}
	if got := *gotRules[0].Deny; got.Reason != "dsl-blocked" {
		t.Fatalf("Rules()[0].Deny = %+v, want reason dsl-blocked", got)
	}
	if gotRules[1].Allow == nil || gotRules[1].Allow.Bandwidth == nil || *gotRules[1].Allow.Bandwidth != 2048 {
		t.Fatalf("Rules()[1].Allow = %+v, want bandwidth 2048", gotRules[1].Allow)
	}
	if gotRules[2].Goto == nil || gotRules[2].Goto.Rule != "allow-open" {
		t.Fatalf("Rules()[2].Goto = %+v, want target allow-open", gotRules[2].Goto)
	}
	if gotRules[3].Allow == nil || gotRules[3].Allow.Bandwidth != nil {
		t.Fatalf("Rules()[3].Allow = %+v, want allow with nil bandwidth", gotRules[3].Allow)
	}

	gotMacros := program.FilterMacros()
	if !reflect.DeepEqual(gotMacros, macros) {
		t.Fatalf("FilterMacros() = %v, want %v", gotMacros, macros)
	}
	if got := program.ReasonRegex(); got != `^dsl-[a-z-]+$` {
		t.Fatalf("ReasonRegex() = %q, want configured regex", got)
	}
	if got := program.RuleCount(); got != 4 {
		t.Fatalf("RuleCount() = %d, want 4", got)
	}
	if got := program.MacroCount(); got != 2 {
		t.Fatalf("MacroCount() = %d, want 2", got)
	}

	// Mutating returned copies and original inputs must not affect the program.
	*gotRules[1].Allow.Bandwidth = 1
	gotRules[0].Deny.Reason = "mutated"
	gotMacros["blocked"] = `uri prefix "/mutated/"`
	delete(gotMacros, "agents")
	bw = 1
	input[0].Deny.Reason = "input-mutated"
	macros["blocked"] = `uri prefix "/input-mutated/"`

	again := program.Rules()
	if *again[1].Allow.Bandwidth != 2048 || again[0].Deny.Reason != "dsl-blocked" {
		t.Fatalf("Rules() changed after external mutation: %+v", again)
	}
	againMacros := program.FilterMacros()
	if againMacros["blocked"] != `uri prefix "/blocked/"` || againMacros["agents"] != `agent keyword "Bot"` || len(againMacros) != 2 {
		t.Fatalf("FilterMacros() changed after external mutation: %v", againMacros)
	}
	if got := program.Evaluate(client.Identity{URI: "/media/x"}); !got.Allowed || got.BandwidthLimit != 2048 {
		t.Fatalf("Evaluate() changed after external mutation: %+v", got)
	}
}

func TestCompiledNilAccessors(t *testing.T) {
	var program *policy.Compiled
	if got := program.Rules(); got == nil || len(got) != 0 {
		t.Fatalf("nil Rules() = %#v, want non-nil empty slice", got)
	}
	if got := program.FilterMacros(); got == nil || len(got) != 0 {
		t.Fatalf("nil FilterMacros() = %#v, want non-nil empty map", got)
	}
	if got := program.ReasonRegex(); got != "" {
		t.Fatalf("nil ReasonRegex() = %q, want empty", got)
	}
	if got := program.RuleCount(); got != 0 {
		t.Fatalf("nil RuleCount() = %d, want 0", got)
	}
	if got := program.MacroCount(); got != 0 {
		t.Fatalf("nil MacroCount() = %d, want 0", got)
	}
}
