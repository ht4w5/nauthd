// Package admin implements nauthd's private read-only diagnostics HTTP interface.
package admin

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/policy"
)

type Metrics interface {
	WritePrometheus(io.Writer)
}

type RulesetReader interface {
	Load() *acl.Ruleset
}

type Handler struct {
	metrics        Metrics
	rulesets       RulesetReader
	compiledPolicy *policy.Compiled
}

func NewHandler(metrics Metrics, rulesets RulesetReader, compiledPolicy *policy.Compiled) *Handler {
	return &Handler{metrics: metrics, rulesets: rulesets, compiledPolicy: compiledPolicy}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/metrics":
		h.serveMetrics(w, r)
	case "/ruleset":
		h.serveRuleset(w, r)
	case "/policy":
		h.servePolicy(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	h.metrics.WritePrometheus(w)
}

type rulesetResponse struct {
	Rules                []ruleResponse `json:"rules"`
	Whitelist            []string       `json:"whitelist"`
	MaxRejectReasonBytes int            `json:"max_reject_reason_bytes"`
}

type ruleResponse struct {
	Kind    string   `json:"kind"`
	Target  string   `json:"target"`
	Reasons []string `json:"reasons"`
}

func (h *Handler) serveRuleset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var ruleset *acl.Ruleset
	if h.rulesets != nil {
		ruleset = h.rulesets.Load()
	}
	response := newRulesetResponse(ruleset)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

func (h *Handler) servePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(newPolicyResponse(h.compiledPolicy))
}

type policyResponse struct {
	ReasonRegex  string               `json:"reason_regex"`
	FilterMacros map[string]string    `json:"filter_macros"`
	Rules        []policyRuleResponse `json:"rules"`
}

type policyRuleResponse struct {
	Name   string               `json:"name"`
	Filter string               `json:"filter"`
	Allow  *policyAllowResponse `json:"allow,omitempty"`
	Deny   *policyDenyResponse  `json:"deny,omitempty"`
	Goto   *policyGotoResponse  `json:"goto,omitempty"`
}

type policyAllowResponse struct {
	Bandwidth *int64 `json:"bandwidth,omitempty"`
}

type policyDenyResponse struct {
	Reason string `json:"reason"`
}

type policyGotoResponse struct {
	Rule string `json:"rule"`
}

func newPolicyResponse(compiled *policy.Compiled) policyResponse {
	response := policyResponse{
		ReasonRegex:  compiled.ReasonRegex(),
		FilterMacros: compiled.FilterMacros(),
		Rules:        make([]policyRuleResponse, 0, compiled.PolicyRuleCount()),
	}
	for _, rule := range compiled.PolicyRules() {
		dumpRule := policyRuleResponse{
			Name:   rule.Name,
			Filter: rule.Filter,
		}
		switch rule.Action() {
		case policy.ActionAllow:
			dumpRule.Allow = &policyAllowResponse{Bandwidth: rule.Allow.Bandwidth}
		case policy.ActionDeny:
			dumpRule.Deny = &policyDenyResponse{Reason: rule.Deny.Reason}
		case policy.ActionGoto:
			dumpRule.Goto = &policyGotoResponse{Rule: rule.Goto.Rule}
		}
		response.Rules = append(response.Rules, dumpRule)
	}
	return response
}

func newRulesetResponse(ruleset *acl.Ruleset) rulesetResponse {
	rules := ruleset.Rules()
	whitelist := ruleset.Whitelist()
	response := rulesetResponse{
		Rules:                make([]ruleResponse, 0, len(rules)),
		Whitelist:            make([]string, 0, len(whitelist)),
		MaxRejectReasonBytes: ruleset.MaxRejectReasonBytes(),
	}
	for _, rule := range rules {
		dumpRule := ruleResponse{
			Reasons: make([]string, len(rule.Reasons)),
		}
		copy(dumpRule.Reasons, rule.Reasons)
		switch rule.Kind {
		case acl.KindCIDR:
			dumpRule.Kind = "cidr"
			dumpRule.Target = rule.Prefix.String()
		case acl.KindUserAgent:
			dumpRule.Kind = "user_agent"
			dumpRule.Target = rule.UserAgent
		default:
			continue
		}
		response.Rules = append(response.Rules, dumpRule)
	}
	for _, prefix := range whitelist {
		response.Whitelist = append(response.Whitelist, prefix.String())
	}
	return response
}
