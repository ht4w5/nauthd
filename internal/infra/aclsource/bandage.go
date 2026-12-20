package aclsource

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

// parseBandage parses a `bandage-v0` payload into Rules. A missing or wrong
// top-level version, a missing or non-array top-level reports field, and other
// malformed payload shapes fail; only reports whose penalty action is `reject`
// become Rules. Malformed individual reports, including missing or malformed
// penalty fields, are skipped with warnings, and a Source whose non-empty
// reports were all skipped fails.
func parseBandage(body []byte, reasonRules acl.ReasonRules) (Result, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return Result{}, fmt.Errorf("invalid bandage-v0 JSON: %w", err)
	}
	if top == nil {
		return Result{}, fmt.Errorf("invalid bandage-v0 payload: top-level must be an object")
	}
	version, err := parseBandageVersion(top)
	if err != nil {
		return Result{}, err
	}
	if version != 0 {
		return Result{}, fmt.Errorf("unsupported bandage-v0 version %d (want 0)", version)
	}

	rawReports, ok := top["reports"]
	if !ok || len(rawReports) == 0 || string(rawReports) == "null" {
		return Result{}, fmt.Errorf("invalid bandage-v0 payload: missing reports array")
	}
	var reports []json.RawMessage
	if err := json.Unmarshal(rawReports, &reports); err != nil {
		return Result{}, fmt.Errorf("invalid bandage-v0 payload: reports must be an array: %w", err)
	}

	var result Result
	for i, reportRaw := range reports {
		prefix := fmt.Sprintf("reports[%d]", i)
		rule, include, warning := parseBandageReport(reportRaw, prefix, reasonRules)
		if warning != "" {
			result.Skipped++
			result.Warnings = append(result.Warnings, warning)
			continue
		}
		if include {
			result.Rules = append(result.Rules, rule)
		}
	}
	if len(reports) > 0 && result.Skipped == len(reports) {
		return result, fmt.Errorf("all %d source rules were malformed and skipped", result.Skipped)
	}
	return result, nil
}

func parseBandageVersion(top map[string]json.RawMessage) (int, error) {
	raw, ok := top["version"]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return 0, fmt.Errorf("invalid bandage-v0 payload: missing version")
	}
	var version int
	if err := json.Unmarshal(raw, &version); err != nil {
		return 0, fmt.Errorf("invalid bandage-v0 payload: version must be 0")
	}
	return version, nil
}

func parseBandageReport(raw json.RawMessage, prefix string, reasonRules acl.ReasonRules) (acl.Rule, bool, string) {
	var report map[string]json.RawMessage
	if err := json.Unmarshal(raw, &report); err != nil || report == nil {
		return acl.Rule{}, false, fmt.Sprintf("%s: report must be an object", prefix)
	}
	action, warning := parseBandageAction(report, prefix)
	if warning != "" {
		return acl.Rule{}, false, warning
	}
	if action != "reject" {
		return acl.Rule{}, false, ""
	}

	targetRaw, ok := report["target"]
	if !ok || len(targetRaw) == 0 || string(targetRaw) == "null" {
		return acl.Rule{}, false, fmt.Sprintf("%s: missing target", prefix)
	}
	var target string
	if err := json.Unmarshal(targetRaw, &target); err != nil {
		return acl.Rule{}, false, fmt.Sprintf("%s: target must be a string", prefix)
	}
	if strings.TrimSpace(target) == "" {
		return acl.Rule{}, false, fmt.Sprintf("%s: empty target", prefix)
	}
	prefixTarget, err := acl.ParseTarget(target)
	if err != nil {
		return acl.Rule{}, false, fmt.Sprintf("%s: %v", prefix, err)
	}

	// Wrong JSON field types skip the report with a warning; a missing, null,
	// or empty reason is replaced by the fallback while the Rule still lives.
	candidate := ""
	if raw, ok := report["reason"]; ok && len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &candidate); err != nil {
			return acl.Rule{}, false, fmt.Sprintf("%s: reason must be a string", prefix)
		}
	}
	return acl.NewCIDRRule(prefixTarget, reasonRules.Resolve(candidate)), true, ""
}

func parseBandageAction(report map[string]json.RawMessage, prefix string) (string, string) {
	raw, ok := report["penalty"]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return "", fmt.Sprintf("%s: missing penalty", prefix)
	}
	var penalty map[string]json.RawMessage
	if err := json.Unmarshal(raw, &penalty); err != nil || penalty == nil {
		return "", fmt.Sprintf("%s: penalty must be an object", prefix)
	}
	raw, ok = penalty["action"]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return "", fmt.Sprintf("%s: missing penalty.action", prefix)
	}
	action := ""
	if err := json.Unmarshal(raw, &action); err != nil {
		return "", fmt.Sprintf("%s: penalty.action must be a string", prefix)
	}
	if action == "" {
		return "", fmt.Sprintf("%s: penalty.action must not be empty", prefix)
	}
	return action, ""
}
