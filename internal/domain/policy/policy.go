// Package policy implements nauthd's post-deny-rule policy DSL.
package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

// Request is the input available to policy filters.
type Request struct {
	IP    netip.Addr
	URI   string
	Agent string
}

// Result is the outcome of evaluating the policy DSL for one Request.
type Result struct {
	Allowed      bool
	RejectReason string
	Bandwidth    int64
}

// Allow returns a default allow Result without a bandwidth limit.
func Allow() Result { return Result{Allowed: true} }

// Deny returns a deny Result carrying a validated reject reason.
func Deny(reason string) Result { return Result{Allowed: false, RejectReason: reason} }

// Rule is one YAML policy rule: a boolean filter plus exactly one action.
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
	Bandwidth int64
}

// DenyAction stops evaluation with deny and a reject reason.
type DenyAction struct {
	Reason string
}

// GotoAction jumps to another rule by name.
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
}

// Program is an immutable compiled policy.
type Program struct {
	rules  []compiledRule
	byName map[string]int
}

// Compile validates and compiles an ordered list of policy rules.
func Compile(rules []Rule, reasonRegex string) (*Program, error) {
	var reasonRE *regexp.Regexp
	if reasonRegex != "" {
		re, err := regexp.Compile(reasonRegex)
		if err != nil {
			return nil, fmt.Errorf("policy.reason_regex %q: %w", reasonRegex, err)
		}
		reasonRE = re
	}

	program := &Program{
		rules:  make([]compiledRule, 0, len(rules)),
		byName: make(map[string]int, len(rules)),
	}
	for i, rule := range rules {
		if strings.TrimSpace(rule.Name) == "" {
			return nil, fmt.Errorf("policy.rules[%d].name must not be empty", i)
		}
		if _, dup := program.byName[rule.Name]; dup {
			return nil, fmt.Errorf("policy.rules[%d]: duplicate rule name %q", i, rule.Name)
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
				"policy rule %q: exactly one of allow, deny, or goto is required",
				rule.Name,
			)
		}
		if rule.Allow != nil && rule.Allow.Bandwidth < 0 {
			return nil, fmt.Errorf(
				"policy rule %q: allow.bandwidth must not be negative",
				rule.Name,
			)
		}
		if rule.Deny != nil {
			if !acl.ValidReason(rule.Deny.Reason) {
				return nil, fmt.Errorf(
					"policy rule %q: invalid deny.reason %q: must be non-empty printable ASCII without colon/whitespace, at most %d bytes",
					rule.Name, rule.Deny.Reason, acl.MaxReasonBytes,
				)
			}
			if reasonRE != nil && !reasonRE.MatchString(rule.Deny.Reason) {
				return nil, fmt.Errorf(
					"policy rule %q: deny.reason %q does not match policy.reason_regex %q",
					rule.Name, rule.Deny.Reason, reasonRegex,
				)
			}
		}
		if rule.Goto != nil && strings.TrimSpace(rule.Goto.Rule) == "" {
			return nil, fmt.Errorf("policy rule %q: goto.rule must not be empty", rule.Name)
		}
		filter, err := parseFilter(rule.Filter)
		if err != nil {
			return nil, fmt.Errorf("policy rule %q filter: %w", rule.Name, err)
		}
		program.byName[rule.Name] = i
		program.rules = append(program.rules, compiledRule{
			name:   rule.Name,
			filter: filter,
			allow:  rule.Allow,
			deny:   rule.Deny,
		})
	}

	for i, rule := range rules {
		if rule.Goto == nil {
			continue
		}
		target, ok := program.byName[rule.Goto.Rule]
		if !ok {
			return nil, fmt.Errorf(
				"policy rule %q: goto target %q does not exist",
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

func (p *Program) checkGotoCycles() error {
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
			return fmt.Errorf("policy rule %q: goto cycle detected", p.rules[i].name)
		case done:
			return nil
		}
		state[i] = visiting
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

// Evaluate runs the policy pipeline for req. A nil or empty Program allows.
func (p *Program) Evaluate(req Request) Result {
	if p == nil || len(p.rules) == 0 {
		return Allow()
	}
	maxSteps := len(p.rules) + 1
	steps := 0
	for idx := 0; idx < len(p.rules); {
		if steps >= maxSteps {
			return Allow()
		}
		steps++
		rule := p.rules[idx]
		if !rule.filter.eval(req) {
			idx++
			continue
		}
		switch {
		case rule.allow != nil:
			return Result{Allowed: true, Bandwidth: rule.allow.Bandwidth}
		case rule.deny != nil:
			return Deny(rule.deny.Reason)
		case rule.isGoto:
			idx = rule.gotoTo
		default:
			idx++
		}
	}
	return Allow()
}
