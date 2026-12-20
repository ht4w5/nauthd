package acl

type uaEntry struct {
	reasons []string
	matched string
}

type uaIndex struct {
	entries map[string]uaEntry
}

func newUAIndex(rules []Rule, maxBytes int) *uaIndex {
	idx := &uaIndex{entries: make(map[string]uaEntry)}
	own := make(map[string][]string)
	for _, rule := range rules {
		if rule.Kind != KindUserAgent || rule.UserAgent == "" {
			continue
		}
		own[rule.UserAgent] = append(own[rule.UserAgent], rule.Reasons...)
	}
	for ua, reasons := range own {
		resolved := sortedUnique(reasons)
		idx.entries[ua] = uaEntry{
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
	entry, ok := idx.entries[ua]
	if !ok {
		return nil, ""
	}
	return entry.reasons, entry.matched
}
