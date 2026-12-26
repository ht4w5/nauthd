package policy_test

import (
	"reflect"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/client"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

type matchRecorder struct {
	matches []policy.PolicyRuleMatch
}

func (r *matchRecorder) ObservePolicyRuleMatch(match policy.PolicyRuleMatch) {
	r.matches = append(r.matches, match)
}

func evaluateObserved(program *policy.Compiled, identity client.Identity) (policy.Evaluation, []policy.PolicyRuleMatch) {
	recorder := &matchRecorder{}
	evaluation := program.EvaluateObserved(identity, recorder)
	return evaluation, recorder.matches
}

func TestRuleActionClassification(t *testing.T) {
	tests := []struct {
		name string
		rule policy.Rule
		want policy.Action
	}{
		{name: "allow", rule: policy.Rule{Name: "a", Allow: &policy.AllowAction{}}, want: policy.ActionAllow},
		{name: "deny", rule: policy.Rule{Name: "d", Deny: &policy.DenyAction{Reason: "why"}}, want: policy.ActionDeny},
		{name: "goto", rule: policy.Rule{Name: "g", Goto: &policy.GotoAction{Rule: "d"}}, want: policy.ActionGoto},
		{name: "none", rule: policy.Rule{Name: "n"}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.rule.Action(); got != tt.want {
				t.Fatalf("Action() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEvaluateObservedOutcomesAndMatches(t *testing.T) {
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
		wantMatches []policy.PolicyRuleMatch
	}{
		{
			name:        "deny action",
			identity:    client.Identity{URI: "/admin/users"},
			wantOutcome: policy.OutcomeDeny,
			wantReason:  "dsl-admin-denied",
			wantMatches: []policy.PolicyRuleMatch{{Name: "deny-admin", Action: policy.ActionDeny}},
		},
		{
			name:        "allow action with bandwidth",
			identity:    client.Identity{URI: "/media/video"},
			wantAllowed: true,
			wantBW:      102400,
			wantOutcome: policy.OutcomeAllow,
			wantMatches: []policy.PolicyRuleMatch{{Name: "throttle-media", Action: policy.ActionAllow}},
		},
		{
			name:        "allow action without bandwidth",
			identity:    client.Identity{URI: "/open/page"},
			wantAllowed: true,
			wantOutcome: policy.OutcomeAllow,
			wantMatches: []policy.PolicyRuleMatch{{Name: "allow-unlimited", Action: policy.ActionAllow}},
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
			wantMatches: []policy.PolicyRuleMatch{
				{Name: "route-legacy", Action: policy.ActionGoto},
				{Name: "legacy-deny", Action: policy.ActionDeny},
			},
		},
		{
			name:        "goto target filter false falls through after target",
			identity:    client.Identity{URI: "/legacy/page", UserAgent: "normal"},
			wantAllowed: true,
			wantBW:      777,
			wantOutcome: policy.OutcomeAllow,
			wantMatches: []policy.PolicyRuleMatch{
				{Name: "route-legacy", Action: policy.ActionGoto},
				{Name: "legacy-after", Action: policy.ActionAllow},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, matches := evaluateObserved(program, tt.identity)
			if got.Decision.Allowed != tt.wantAllowed ||
				got.Decision.BandwidthLimit != tt.wantBW ||
				got.Decision.RejectReason != tt.wantReason {
				t.Fatalf("EvaluateObserved() Decision = %+v, want allowed=%v bw=%d reason=%q",
					got.Decision, tt.wantAllowed, tt.wantBW, tt.wantReason)
			}
			if got.Outcome != tt.wantOutcome {
				t.Fatalf("EvaluateObserved() Outcome = %q, want %q", got.Outcome, tt.wantOutcome)
			}
			if !reflect.DeepEqual(matches, tt.wantMatches) {
				t.Fatalf("EvaluateObserved() matches = %+v, want %+v", matches, tt.wantMatches)
			}
		})
	}
}

func TestEvaluateObservedNilAndEmptyPolicy(t *testing.T) {
	for _, tt := range []struct {
		name     string
		program  *policy.Compiled
		identity client.Identity
	}{
		{name: "nil program", program: nil, identity: client.Identity{URI: "/admin"}},
		{name: "empty program", program: mustCompile(t, nil, ""), identity: client.Identity{URI: "/admin"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, matches := evaluateObserved(tt.program, tt.identity)
			if !got.Decision.Allowed || got.Decision.BandwidthLimit != 0 || got.Decision.RejectReason != "" {
				t.Fatalf("EvaluateObserved() Decision = %+v, want allow", got.Decision)
			}
			if got.Outcome != policy.OutcomeDefaultAllow {
				t.Fatalf("EvaluateObserved() Outcome = %q, want %q", got.Outcome, policy.OutcomeDefaultAllow)
			}
			if len(matches) != 0 {
				t.Fatalf("EvaluateObserved() matches = %+v, want empty", matches)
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

	gotRules := program.PolicyRules()
	if len(gotRules) != len(input) {
		t.Fatalf("PolicyRules() len = %d, want %d", len(gotRules), len(input))
	}
	for i, want := range input {
		if got := gotRules[i]; got.Name != want.Name || got.Filter != want.Filter {
			t.Fatalf("PolicyRules()[%d] = %+v, want name=%q filter=%q", i, got, want.Name, want.Filter)
		}
	}
	if got := *gotRules[0].Deny; got.Reason != "dsl-blocked" {
		t.Fatalf("PolicyRules()[0].Deny = %+v, want reason dsl-blocked", got)
	}
	if gotRules[1].Allow == nil || gotRules[1].Allow.Bandwidth == nil || *gotRules[1].Allow.Bandwidth != 2048 {
		t.Fatalf("PolicyRules()[1].Allow = %+v, want bandwidth 2048", gotRules[1].Allow)
	}
	if gotRules[2].Goto == nil || gotRules[2].Goto.Rule != "allow-open" {
		t.Fatalf("PolicyRules()[2].Goto = %+v, want target allow-open", gotRules[2].Goto)
	}
	if gotRules[3].Allow == nil || gotRules[3].Allow.Bandwidth != nil {
		t.Fatalf("PolicyRules()[3].Allow = %+v, want allow with nil bandwidth", gotRules[3].Allow)
	}

	gotMacros := program.FilterMacros()
	if !reflect.DeepEqual(gotMacros, macros) {
		t.Fatalf("FilterMacros() = %v, want %v", gotMacros, macros)
	}
	if got := program.ReasonRegex(); got != `^dsl-[a-z-]+$` {
		t.Fatalf("ReasonRegex() = %q, want configured regex", got)
	}
	if got := program.PolicyRuleCount(); got != 4 {
		t.Fatalf("PolicyRuleCount() = %d, want 4", got)
	}
	if got := program.FilterMacroCount(); got != 2 {
		t.Fatalf("FilterMacroCount() = %d, want 2", got)
	}

	// Mutating returned copies and original inputs must not affect the program.
	*gotRules[1].Allow.Bandwidth = 1
	gotRules[0].Deny.Reason = "mutated"
	gotMacros["blocked"] = `uri prefix "/mutated/"`
	delete(gotMacros, "agents")
	bw = 1
	input[0].Deny.Reason = "input-mutated"
	macros["blocked"] = `uri prefix "/input-mutated/"`

	again := program.PolicyRules()
	if *again[1].Allow.Bandwidth != 2048 || again[0].Deny.Reason != "dsl-blocked" {
		t.Fatalf("PolicyRules() changed after external mutation: %+v", again)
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
	if got := program.PolicyRules(); got == nil || len(got) != 0 {
		t.Fatalf("nil PolicyRules() = %#v, want non-nil empty slice", got)
	}
	if got := program.FilterMacros(); got == nil || len(got) != 0 {
		t.Fatalf("nil FilterMacros() = %#v, want non-nil empty map", got)
	}
	if got := program.ReasonRegex(); got != "" {
		t.Fatalf("nil ReasonRegex() = %q, want empty", got)
	}
	if got := program.PolicyRuleCount(); got != 0 {
		t.Fatalf("nil PolicyRuleCount() = %d, want 0", got)
	}
	if got := program.FilterMacroCount(); got != 0 {
		t.Fatalf("nil FilterMacroCount() = %d, want 0", got)
	}
}

type noAllocMatchSink struct {
	matches int
}

func (s *noAllocMatchSink) ObservePolicyRuleMatch(policy.PolicyRuleMatch) {
	s.matches++
}

var allocationTestSink noAllocMatchSink

func TestEvaluateObservedDoesNotAllocate(t *testing.T) {
	program := mustCompile(t, []policy.Rule{
		allowPolicyRule("throttle-media", `uri prefix "/media/"`, 102400),
	}, "")
	identity := client.Identity{URI: "/media/video", UserAgent: "agent"}
	if got := program.Evaluate(identity); !got.Allowed || got.BandwidthLimit != 102400 {
		t.Fatalf("Evaluate() = %+v, want allow with bandwidth 102400", got)
	}
	allocs := testing.AllocsPerRun(1000, func() {
		allocationTestSink.matches = 0
		_ = program.EvaluateObserved(identity, &allocationTestSink)
	})
	if allocs != 0 {
		t.Fatalf("EvaluateObserved() allocations per call = %v, want 0", allocs)
	}
	if allocationTestSink.matches != 1 {
		t.Fatalf("EvaluateObserved() observed matches = %d, want 1", allocationTestSink.matches)
	}
}
