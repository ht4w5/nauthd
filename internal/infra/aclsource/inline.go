package aclsource

import (
	"context"
	"fmt"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

type InlineRule struct {
	CIDR      string
	UserAgent string
	Reason    string
}

type InlineSource struct {
	name        string
	reasonRules acl.ReasonRules
	rules       []InlineRule
}

// NewInlineSource validates the inline Source definition and builds its Rules.
// reasonFallback defaults to name when nil.
func NewInlineSource(name, reasonRegex string, reasonFallback *string, rules []InlineRule) (*InlineSource, error) {
	fallback := name
	if reasonFallback != nil {
		fallback = *reasonFallback
	}
	reasonRules, err := acl.NewReasonRules(reasonRegex, fallback)
	if err != nil {
		return nil, fmt.Errorf("source %q: %w", name, err)
	}
	return &InlineSource{name: name, reasonRules: reasonRules, rules: rules}, nil
}

func (s *InlineSource) Name() string { return s.name }

func (s *InlineSource) Load(ctx context.Context) (Result, error) {
	_ = ctx
	rules := make([]acl.Rule, 0, len(s.rules))
	for i, inlineRule := range s.rules {
		hasCIDR := strings.TrimSpace(inlineRule.CIDR) != ""
		hasUA := inlineRule.UserAgent != ""
		switch {
		case hasCIDR && hasUA:
			return Result{}, fmt.Errorf("source %q rule %d: exactly one of cidr or user_agent is allowed", s.name, i)
		case !hasCIDR && !hasUA:
			return Result{}, fmt.Errorf("source %q rule %d: one of cidr or user_agent is required", s.name, i)
		case hasUA:
			reason := s.reasonRules.Resolve(inlineRule.Reason)
			rules = append(rules, acl.NewUserAgentRule(inlineRule.UserAgent, reason))
		default:
			prefix, err := acl.ParsePrefix(inlineRule.CIDR)
			if err != nil {
				return Result{}, fmt.Errorf("source %q rule %d: %w", s.name, i, err)
			}
			reason := s.reasonRules.Resolve(inlineRule.Reason)
			rules = append(rules, acl.NewCIDRRule(prefix, reason))
		}
	}
	return Result{Rules: rules}, nil
}
