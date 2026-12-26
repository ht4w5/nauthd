package policy

import (
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/client"
)

func TestEvaluateStepGuardFailsClosed(t *testing.T) {
	filter, err := parseFilter(`uri prefix "/"`, nil)
	if err != nil {
		t.Fatalf("parseFilter() error = %v", err)
	}
	compiled := &Compiled{rules: []compiledRule{{
		name:   "loop",
		filter: filter,
		gotoTo: 0,
		isGoto: true,
		action: ActionGoto,
	}}}
	got := compiled.Evaluate(client.Identity{URI: "/x"})
	if got.Allowed || got.RejectReason != "policy-evaluation-limit" {
		t.Fatalf("Evaluate() = %+v, want fail-closed deny policy-evaluation-limit", got)
	}
	detailed := compiled.EvaluateDetailed(client.Identity{URI: "/x"})
	if detailed.Decision.Allowed || detailed.Decision.RejectReason != "policy-evaluation-limit" {
		t.Fatalf("EvaluateDetailed() Decision = %+v, want fail-closed deny policy-evaluation-limit", detailed.Decision)
	}
	if detailed.Outcome != OutcomeDeny {
		t.Fatalf("EvaluateDetailed() Outcome = %q, want %q", detailed.Outcome, OutcomeDeny)
	}
	if len(detailed.Matches) == 0 || detailed.Matches[0].Rule != "loop" || detailed.Matches[0].Action != ActionGoto {
		t.Fatalf("EvaluateDetailed() Matches = %+v, want loop goto matches", detailed.Matches)
	}
}
