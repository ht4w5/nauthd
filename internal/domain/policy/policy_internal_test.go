package policy

import (
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/client"
)

type internalMatchSink struct {
	matches []PolicyRuleMatch
}

func (s *internalMatchSink) ObservePolicyRuleMatch(match PolicyRuleMatch) {
	s.matches = append(s.matches, match)
}

func TestEvaluateStepGuardFailsClosed(t *testing.T) {
	filter, err := parseFilter(`uri prefix "/"`, nil)
	if err != nil {
		t.Fatalf("parseFilter() error = %v", err)
	}
	compiled := &Compiled{rules: []compiledRule{{
		name:   "loop",
		filter: filter,
		gotoTo: 0,
		action: ActionGoto,
	}}}
	got := compiled.Evaluate(client.Identity{URI: "/x"})
	if got.Allowed || got.RejectReason != "policy-evaluation-limit" {
		t.Fatalf("Evaluate() = %+v, want fail-closed deny policy-evaluation-limit", got)
	}
	sink := &internalMatchSink{}
	observed := compiled.EvaluateObserved(client.Identity{URI: "/x"}, sink)
	if observed.Decision.Allowed || observed.Decision.RejectReason != "policy-evaluation-limit" {
		t.Fatalf("EvaluateObserved() Decision = %+v, want fail-closed deny policy-evaluation-limit", observed.Decision)
	}
	if observed.Outcome != OutcomeDeny {
		t.Fatalf("EvaluateObserved() Outcome = %q, want %q", observed.Outcome, OutcomeDeny)
	}
	if len(sink.matches) == 0 || sink.matches[0].Name != "loop" || sink.matches[0].Action != ActionGoto {
		t.Fatalf("ObservePolicyRuleMatch matches = %+v, want loop goto matches", sink.matches)
	}
}
