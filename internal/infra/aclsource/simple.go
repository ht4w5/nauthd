package aclsource

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

// parseSimple parses a `simple` payload into Rules. Payload-level shape
// problems fail; malformed individual entries are skipped with warnings, and a
// Source whose non-empty entries were all skipped fails.
func parseSimple(body []byte, policy acl.ReasonPolicy) (Result, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return Result{}, fmt.Errorf("invalid simple JSON: %w", err)
	}
	if top == nil {
		return Result{}, fmt.Errorf("invalid simple payload: top-level must be an object")
	}
	findingsRaw, hasFindings := top["findings"]
	uaRaw, hasUA := top["findings_ua"]
	if !hasFindings && !hasUA {
		return Result{}, fmt.Errorf("invalid simple payload: missing both findings and findings_ua")
	}
	var result Result
	rawCount := 0
	appendGroup := func(raw json.RawMessage, isUA bool, label string) error {
		if len(raw) == 0 || string(raw) == "null" {
			return nil
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			return fmt.Errorf("invalid simple payload: %s must be an array: %w", label, err)
		}
		for i, entryRaw := range entries {
			rawCount++
			prefix := fmt.Sprintf("%s[%d]", label, i)
			rule, warning := parseSimpleEntry(entryRaw, isUA, prefix, policy)
			if warning != "" {
				result.Skipped++
				result.Warnings = append(result.Warnings, warning)
				continue
			}
			result.Rules = append(result.Rules, rule)
		}
		return nil
	}
	if hasFindings {
		if err := appendGroup(findingsRaw, false, "findings"); err != nil {
			return Result{}, err
		}
	}
	if hasUA {
		if err := appendGroup(uaRaw, true, "findings_ua"); err != nil {
			return Result{}, err
		}
	}
	if rawCount > 0 && result.Skipped == rawCount {
		return result, fmt.Errorf("all %d source entries were malformed and skipped", rawCount)
	}
	return result, nil
}

func parseSimpleEntry(raw json.RawMessage, isUA bool, prefix string, policy acl.ReasonPolicy) (acl.Rule, string) {
	var entry map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entry); err != nil || entry == nil {
		return acl.Rule{}, fmt.Sprintf("%s: entry must be an object", prefix)
	}
	targetRaw, ok := entry["target"]
	if !ok || len(targetRaw) == 0 || string(targetRaw) == "null" {
		return acl.Rule{}, fmt.Sprintf("%s: missing target", prefix)
	}
	var target string
	if err := json.Unmarshal(targetRaw, &target); err != nil {
		return acl.Rule{}, fmt.Sprintf("%s: target must be a string", prefix)
	}
	reasons, reasonsWarning := parseSimpleReasons(entry, prefix, policy)
	if reasonsWarning != "" {
		return acl.Rule{}, reasonsWarning
	}
	if isUA {
		if target == "" {
			return acl.Rule{}, fmt.Sprintf("%s: empty user_agent target", prefix)
		}
		return acl.NewUserAgentRule(target, reasons...), ""
	}
	if strings.TrimSpace(target) == "" {
		return acl.Rule{}, fmt.Sprintf("%s: empty target", prefix)
	}
	prefixTarget, err := acl.ParseTarget(target)
	if err != nil {
		return acl.Rule{}, fmt.Sprintf("%s: %v", prefix, err)
	}
	return acl.NewCIDRRule(prefixTarget, reasons...), ""
}

// parseSimpleReasons resolves reasons from `reasons`, falling back to splitting
// `reasons_str` on colon when `reasons` is absent. Wrong JSON field types skip
// the entry with a warning; Reason content problems never skip the Rule and
// resolve through the Source ReasonPolicy to its fallback instead.
func parseSimpleReasons(entry map[string]json.RawMessage, prefix string, policy acl.ReasonPolicy) ([]string, string) {
	var candidates []string
	if raw, ok := entry["reasons"]; ok && len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &candidates); err != nil {
			return nil, fmt.Sprintf("%s: reasons must be an array of strings", prefix)
		}
	} else if raw, ok := entry["reasons_str"]; ok && len(raw) > 0 && string(raw) != "null" {
		var reasonsStr string
		if err := json.Unmarshal(raw, &reasonsStr); err != nil {
			return nil, fmt.Sprintf("%s: reasons_str must be a string", prefix)
		}
		if reasonsStr != "" {
			candidates = strings.Split(reasonsStr, ":")
		}
	}
	if len(candidates) == 0 {
		return []string{policy.Fallback()}, ""
	}
	resolved := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		resolved = append(resolved, policy.Resolve(candidate))
	}
	return resolved, ""
}
