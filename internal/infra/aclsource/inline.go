package aclsource

import (
	"context"
	"fmt"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

type InlineEntry struct {
	CIDR      string
	UserAgent string
	Reason    string
}

type InlineSource struct {
	name    string
	policy  acl.ReasonPolicy
	entries []InlineEntry
}

// NewInlineSource validates the inline Source definition and builds its Rules.
// reasonFallback defaults to name when nil.
func NewInlineSource(name, reasonRegex string, reasonFallback *string, entries []InlineEntry) (*InlineSource, error) {
	fallback := name
	if reasonFallback != nil {
		fallback = *reasonFallback
	}
	policy, err := acl.NewReasonPolicy(reasonRegex, fallback)
	if err != nil {
		return nil, fmt.Errorf("source %q: %w", name, err)
	}
	return &InlineSource{name: name, policy: policy, entries: entries}, nil
}

func (s *InlineSource) Name() string { return s.name }

func (s *InlineSource) Load(ctx context.Context) (Result, error) {
	_ = ctx
	rules := make([]acl.Rule, 0, len(s.entries))
	for i, entry := range s.entries {
		hasCIDR := strings.TrimSpace(entry.CIDR) != ""
		hasUA := entry.UserAgent != ""
		switch {
		case hasCIDR && hasUA:
			return Result{}, fmt.Errorf("source %q entry %d: exactly one of cidr or user_agent is allowed", s.name, i)
		case !hasCIDR && !hasUA:
			return Result{}, fmt.Errorf("source %q entry %d: one of cidr or user_agent is required", s.name, i)
		case hasUA:
			reason := s.policy.Resolve(entry.Reason)
			rules = append(rules, acl.NewUserAgentRule(entry.UserAgent, reason))
		default:
			prefix, err := acl.ParsePrefix(entry.CIDR)
			if err != nil {
				return Result{}, fmt.Errorf("source %q entry %d: %w", s.name, i, err)
			}
			reason := s.policy.Resolve(entry.Reason)
			rules = append(rules, acl.NewCIDRRule(prefix, reason))
		}
	}
	return Result{Rules: rules}, nil
}

// BuildInlineRules validates and loads an inline Source in one step.
func BuildInlineRules(name, reasonRegex string, reasonFallback *string, entries []InlineEntry) ([]acl.Rule, error) {
	src, err := NewInlineSource(name, reasonRegex, reasonFallback, entries)
	if err != nil {
		return nil, err
	}
	res, err := src.Load(context.Background())
	if err != nil {
		return nil, err
	}
	return res.Rules, nil
}
