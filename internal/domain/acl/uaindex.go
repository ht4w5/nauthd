package acl

type uaRule struct {
	reasons []string
	matched string
}

type uaIndex struct {
	rules map[string]uaRule
}

func newUAIndex(rules []Rule, maxBytes int) *uaIndex {
	idx := &uaIndex{rules: make(map[string]uaRule)}
	own := make(map[string][]string)
	for _, rule := range rules {
		if rule.Kind != KindUserAgent || rule.UserAgent == "" {
			continue
		}
		own[rule.UserAgent] = append(own[rule.UserAgent], rule.Reasons...)
	}
	for ua, reasons := range own {
		resolved := sortedUnique(reasons)
		idx.rules[ua] = uaRule{
			reasons: resolved,
			matched: JoinSortedReasons(resolved, maxBytes),
		}
	}
	return idx
}

func (idx *uaIndex) lookup(ua string) ([]string, string) {
	if idx == nil || ua == "" {
		return nil, ""
	}
	rule, ok := idx.rules[ua]
	if !ok {
		return nil, ""
	}
	return rule.reasons, rule.matched
}
