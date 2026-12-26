package acl

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	MaxReasonBytes              = 256
	DefaultMaxRejectReasonBytes = 2048
)

// ValidReason reports whether reason satisfies the built-in reason rules:
// non-empty printable ASCII 0x21..0x7e, no colon, at most MaxReasonBytes bytes.
func ValidReason(reason string) bool {
	if len(reason) == 0 || len(reason) > MaxReasonBytes {
		return false
	}
	for i := 0; i < len(reason); i++ {
		b := reason[i]
		if b < 0x21 || b > 0x7e || b == ':' {
			return false
		}
	}
	return true
}

// ReasonRules resolves candidate reasons against the built-in rules and an
// optional narrowing regex, replacing invalid candidates with the fallback.
type ReasonRules struct {
	regex    *regexp.Regexp
	fallback string
}

func NewReasonRules(pattern, fallback string) (ReasonRules, error) {
	var re *regexp.Regexp
	if pattern != "" {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return ReasonRules{}, fmt.Errorf("invalid reason_regex %q: %w", pattern, err)
		}
		re = compiled
	}
	if !ValidReason(fallback) {
		return ReasonRules{}, fmt.Errorf(
			"invalid reason_fallback %q: must be non-empty printable ASCII without colon/whitespace, at most %d bytes",
			fallback, MaxReasonBytes,
		)
	}
	if re != nil && !re.MatchString(fallback) {
		return ReasonRules{}, fmt.Errorf("reason_fallback %q does not match reason_regex %q", fallback, pattern)
	}
	return ReasonRules{regex: re, fallback: fallback}, nil
}

func (r ReasonRules) Resolve(candidate string) string {
	if ValidReason(candidate) && (r.regex == nil || r.regex.MatchString(candidate)) {
		return candidate
	}
	return r.fallback
}

func (r ReasonRules) Fallback() string { return r.fallback }

// JoinSortedReasons joins already sorted, unique reasons within maxBytes.
// The first reason is always included whole, even when it exceeds maxBytes.
func JoinSortedReasons(reasons []string, maxBytes int) string {
	if len(reasons) == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxRejectReasonBytes
	}
	var b strings.Builder
	for _, reason := range reasons {
		if reason == "" {
			continue
		}
		sepLen := 0
		if b.Len() > 0 {
			sepLen = 1
		}
		if b.Len() > 0 && b.Len()+sepLen+len(reason) > maxBytes {
			break
		}
		if sepLen == 1 {
			b.WriteByte(':')
		}
		b.WriteString(reason)
	}
	return b.String()
}

// joinMergedReasons joins the sorted, deduplicated union of two sorted,
// unique reason slices within maxBytes without allocating an intermediate
// merged slice. The first non-empty reason is always included whole, even when
// it exceeds maxBytes.
func joinMergedReasons(a, b []string, maxBytes int) string {
	if len(a) == 0 && len(b) == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxRejectReasonBytes
	}
	total := 0
	maxLen := 0
	for _, reasons := range [2][]string{a, b} {
		for _, reason := range reasons {
			if len(reason) == 0 {
				continue
			}
			total += len(reason) + 1
			if len(reason) > maxLen {
				maxLen = len(reason)
			}
		}
	}
	if total == 0 {
		return ""
	}
	capHint := total
	if capHint > maxBytes {
		capHint = maxBytes
	}
	if capHint < maxLen {
		capHint = maxLen
	}

	var builder strings.Builder
	builder.Grow(capHint)
	i, j := 0, 0
	var last string
	haveLast := false
	for i < len(a) || j < len(b) {
		var reason string
		switch {
		case j >= len(b) || (i < len(a) && a[i] < b[j]):
			reason = a[i]
			i++
		case i >= len(a) || b[j] < a[i]:
			reason = b[j]
			j++
		default:
			reason = a[i]
			i++
			j++
		}
		if reason == "" {
			continue
		}
		if haveLast && reason == last {
			continue
		}
		last = reason
		haveLast = true
		sepLen := 0
		if builder.Len() > 0 {
			sepLen = 1
		}
		if builder.Len() > 0 && builder.Len()+sepLen+len(reason) > maxBytes {
			break
		}
		if sepLen == 1 {
			builder.WriteByte(':')
		}
		builder.WriteString(reason)
	}
	return builder.String()
}

// MergeSortedReasons returns the sorted, deduplicated union of two sorted,
// unique reason slices without mutating either input.
func MergeSortedReasons(a, b []string) []string {
	if len(a) == 0 {
		return append([]string(nil), b...)
	}
	if len(b) == 0 {
		return append([]string(nil), a...)
	}
	out := make([]string, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] < b[j]:
			out = append(out, a[i])
			i++
		case a[i] > b[j]:
			out = append(out, b[j])
			j++
		default:
			out = append(out, a[i])
			i++
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}

func sortedUnique(reasons []string) []string {
	if len(reasons) == 0 {
		return nil
	}
	cp := make([]string, 0, len(reasons))
	for _, r := range reasons {
		if r != "" {
			cp = append(cp, r)
		}
	}
	sort.Strings(cp)
	out := cp[:0]
	for _, r := range cp {
		if len(out) == 0 || out[len(out)-1] != r {
			out = append(out, r)
		}
	}
	return out
}
