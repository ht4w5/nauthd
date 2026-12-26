// Package policy implements nauthd's Policy DSL evaluated after deny Rules.
package policy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
)

// Rule is one YAML Policy rule: a boolean filter plus exactly one action.
type Rule struct {
	Name   string
	Filter string
	Allow  *AllowAction
	Deny   *DenyAction
	Goto   *GotoAction
}

// AllowAction stops evaluation with allow and an optional bandwidth limit in
// bytes per second.
type AllowAction struct {
	Bandwidth *int64
}

// DenyAction stops evaluation with deny and a reject reason.
type DenyAction struct {
	Reason string
}

// GotoAction jumps to another Policy rule by name.
type GotoAction struct {
	Rule string
}

type compiledRule struct {
	name   string
	filter expr
	allow  *AllowAction
	deny   *DenyAction
	gotoTo int
	isGoto bool
	action Action
}

// Outcome is the final result of evaluating a Compiled Policy.
type Outcome string

const (
	OutcomeAllow        Outcome = "allow"
	OutcomeDeny         Outcome = "deny"
	OutcomeDefaultAllow Outcome = "default_allow"
)

// Action is the action attached to a matched Policy rule.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
	ActionGoto  Action = "goto"
)

// RuleMatch records one Policy rule whose filter matched during evaluation.
type RuleMatch struct {
	Rule   string
	Action Action
}

// Evaluation is the detailed result of evaluating a Compiled Policy.
type Evaluation struct {
	Decision acl.Decision
	Outcome  Outcome
	Matches  []RuleMatch
}

// Compiled is an immutable compiled Policy.
type Compiled struct {
	rules        []compiledRule
	byName       map[string]int
	sourceRules  []Rule
	filterMacros map[string]string
	reasonRegex  string
}

// Compile validates and compiles an ordered list of Policy rules and the
// pre-defined filter macros available to their filters.
func Compile(rules []Rule, reasonRegex string, filterMacros map[string]string) (*Compiled, error) {
	macroDefs := copyStringMap(filterMacros)
	macros, err := newMacroTable(macroDefs)
	if err != nil {
		return nil, err
	}
	var reasonRE *regexp.Regexp
	if reasonRegex != "" {
		re, err := regexp.Compile(reasonRegex)
		if err != nil {
			return nil, fmt.Errorf("policy.reason_regex %q: %w", reasonRegex, err)
		}
		reasonRE = re
	}

	program := &Compiled{
		rules:        make([]compiledRule, 0, len(rules)),
		byName:       make(map[string]int, len(rules)),
		sourceRules:  make([]Rule, 0, len(rules)),
		filterMacros: macroDefs,
		reasonRegex:  reasonRegex,
	}
	for i, rule := range rules {
		if strings.TrimSpace(rule.Name) == "" {
			return nil, fmt.Errorf("policy.rules[%d].name must not be empty", i)
		}
		if _, dup := program.byName[rule.Name]; dup {
			return nil, fmt.Errorf("policy.rules[%d]: duplicate Policy rule name %q", i, rule.Name)
		}
		actionCount := 0
		if rule.Allow != nil {
			actionCount++
		}
		if rule.Deny != nil {
			actionCount++
		}
		if rule.Goto != nil {
			actionCount++
		}
		if actionCount != 1 {
			return nil, fmt.Errorf(
				"Policy rule %q: exactly one of allow, deny, or goto is required",
				rule.Name,
			)
		}
		if rule.Allow != nil && rule.Allow.Bandwidth != nil && *rule.Allow.Bandwidth <= 0 {
			return nil, fmt.Errorf(
				"Policy rule %q: allow.bandwidth must be positive",
				rule.Name,
			)
		}
		if rule.Deny != nil {
			if !acl.ValidReason(rule.Deny.Reason) {
				return nil, fmt.Errorf(
					"Policy rule %q: invalid deny.reason %q: must be non-empty printable ASCII without colon/whitespace, at most %d bytes",
					rule.Name, rule.Deny.Reason, acl.MaxReasonBytes,
				)
			}
			if reasonRE != nil && !reasonRE.MatchString(rule.Deny.Reason) {
				return nil, fmt.Errorf(
					"Policy rule %q: deny.reason %q does not match policy.reason_regex %q",
					rule.Name, rule.Deny.Reason, reasonRegex,
				)
			}
		}
		if rule.Goto != nil && strings.TrimSpace(rule.Goto.Rule) == "" {
			return nil, fmt.Errorf("Policy rule %q: goto.rule must not be empty", rule.Name)
		}
		filter, err := parseFilter(rule.Filter, macros)
		if err != nil {
			return nil, fmt.Errorf("Policy rule %q filter: %w", rule.Name, err)
		}
		program.byName[rule.Name] = i
		compiled := compiledRule{
			name:   rule.Name,
			filter: filter,
		}
		switch {
		case rule.Allow != nil:
			compiled.allow = cloneAllowAction(rule.Allow)
			compiled.action = ActionAllow
		case rule.Deny != nil:
			compiled.deny = &DenyAction{Reason: rule.Deny.Reason}
			compiled.action = ActionDeny
		case rule.Goto != nil:
			compiled.action = ActionGoto
		}
		program.rules = append(program.rules, compiled)
		program.sourceRules = append(program.sourceRules, cloneRule(rule))
	}

	for i, rule := range rules {
		if rule.Goto == nil {
			continue
		}
		target, ok := program.byName[rule.Goto.Rule]
		if !ok {
			return nil, fmt.Errorf(
				"Policy rule %q: goto target %q does not exist",
				rule.Name, rule.Goto.Rule,
			)
		}
		program.rules[i].gotoTo = target
		program.rules[i].isGoto = true
	}
	if err := program.checkGotoCycles(); err != nil {
		return nil, err
	}
	return program, nil
}

func (p *Compiled) checkGotoCycles() error {
	const (
		unvisited = 0
		visiting  = 1
		done      = 2
	)
	state := make([]uint8, len(p.rules))
	var visit func(int) error
	visit = func(i int) error {
		switch state[i] {
		case visiting:
			return fmt.Errorf("Policy rule %q: goto cycle detected", p.rules[i].name)
		case done:
			return nil
		}
		state[i] = visiting
		// Normal fallthrough advances to the next Policy rule; a goto adds a jump to
		// its target. Any cycle through either edge can loop at runtime.
		if i+1 < len(p.rules) {
			if err := visit(i + 1); err != nil {
				return err
			}
		}
		if p.rules[i].isGoto {
			if err := visit(p.rules[i].gotoTo); err != nil {
				return err
			}
		}
		state[i] = done
		return nil
	}
	for i := range p.rules {
		if err := visit(i); err != nil {
			return err
		}
	}
	return nil
}

// Evaluate runs the Policy pipeline for identity and returns its Decision.
// A nil or empty Compiled Policy allows.
func (p *Compiled) Evaluate(identity client.Identity) acl.Decision {
	return p.EvaluateDetailed(identity).Decision
}

// EvaluateDetailed runs the Policy pipeline and reports the final outcome plus
// every matching Policy rule in evaluation order.
func (p *Compiled) EvaluateDetailed(identity client.Identity) Evaluation {
	if p == nil || len(p.rules) == 0 {
		return Evaluation{Decision: acl.Allow(), Outcome: OutcomeDefaultAllow}
	}
	maxSteps := len(p.rules) + 1
	steps := 0
	var matches []RuleMatch
	for idx := 0; idx < len(p.rules); {
		if steps >= maxSteps {
			return Evaluation{
				Decision: acl.Deny("policy-evaluation-limit"),
				Outcome:  OutcomeDeny,
				Matches:  matches,
			}
		}
		steps++
		rule := p.rules[idx]
		if !rule.filter.eval(identity) {
			idx++
			continue
		}
		matches = append(matches, RuleMatch{Rule: rule.name, Action: rule.action})
		switch {
		case rule.allow != nil:
			var bandwidth int64
			if rule.allow.Bandwidth != nil {
				bandwidth = *rule.allow.Bandwidth
			}
			return Evaluation{
				Decision: acl.AllowWithBandwidth(bandwidth),
				Outcome:  OutcomeAllow,
				Matches:  matches,
			}
		case rule.deny != nil:
			return Evaluation{
				Decision: acl.Deny(rule.deny.Reason),
				Outcome:  OutcomeDeny,
				Matches:  matches,
			}
		case rule.isGoto:
			idx = rule.gotoTo
		default:
			idx++
		}
	}
	return Evaluation{
		Decision: acl.Allow(),
		Outcome:  OutcomeDefaultAllow,
		Matches:  matches,
	}
}

// Rules returns a deep copy of the configured Policy rules in evaluation order.
func (p *Compiled) Rules() []Rule {
	if p == nil {
		return []Rule{}
	}
	out := make([]Rule, len(p.sourceRules))
	for i, rule := range p.sourceRules {
		out[i] = cloneRule(rule)
	}
	return out
}

// FilterMacros returns a copy of the configured filter macro definitions.
func (p *Compiled) FilterMacros() map[string]string {
	if p == nil {
		return map[string]string{}
	}
	return copyStringMap(p.filterMacros)
}

// ReasonRegex returns the configured deny reason narrowing regex, if any.
func (p *Compiled) ReasonRegex() string {
	if p == nil {
		return ""
	}
	return p.reasonRegex
}

// RuleCount returns the number of configured Policy rules.
func (p *Compiled) RuleCount() int {
	if p == nil {
		return 0
	}
	return len(p.sourceRules)
}

// MacroCount returns the number of configured filter macros.
func (p *Compiled) MacroCount() int {
	if p == nil {
		return 0
	}
	return len(p.filterMacros)
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneAllowAction(in *AllowAction) *AllowAction {
	if in == nil {
		return nil
	}
	out := &AllowAction{}
	if in.Bandwidth != nil {
		v := *in.Bandwidth
		out.Bandwidth = &v
	}
	return out
}

func cloneRule(rule Rule) Rule {
	out := Rule{
		Name:   rule.Name,
		Filter: rule.Filter,
	}
	if rule.Allow != nil {
		out.Allow = cloneAllowAction(rule.Allow)
	}
	if rule.Deny != nil {
		out.Deny = &DenyAction{Reason: rule.Deny.Reason}
	}
	if rule.Goto != nil {
		out.Goto = &GotoAction{Rule: rule.Goto.Rule}
	}
	return out
}
