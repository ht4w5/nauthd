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
	}}}
	got := compiled.Evaluate(client.Identity{URI: "/x"})
	if got.Allowed || got.RejectReason != "policy-evaluation-limit" {
		t.Fatalf("Evaluate() = %+v, want fail-closed deny policy-evaluation-limit", got)
	}
}
