package acl

import (
	"net/netip"
	"sort"
)

type ipNode struct {
	child   [2]*ipNode
	own     []string
	reasons []string
	matched string
}

type ipIndex struct {
	root4 *ipNode
	root6 *ipNode
}

func newIPIndex(rules []Rule, maxBytes int) *ipIndex {
	idx := &ipIndex{root4: &ipNode{}, root6: &ipNode{}}
	for _, rule := range rules {
		if rule.Kind != KindCIDR || !rule.Prefix.IsValid() {
			continue
		}
		prefix := NormalizePrefix(rule.Prefix)
		if !prefix.IsValid() {
			continue
		}
		var root *ipNode
		var data []byte
		if prefix.Addr().Is4() {
			root = idx.root4
			a := prefix.Addr().As4()
			data = a[:]
		} else {
			root = idx.root6
			a := prefix.Addr().As16()
			data = a[:]
		}
		node := root
		bits := prefix.Bits()
		for i := 0; i < bits; i++ {
			b := (data[i/8] >> uint(7-i%8)) & 1
			if node.child[b] == nil {
				node.child[b] = &ipNode{}
			}
			node = node.child[b]
		}
		node.own = append(node.own, rule.Reasons...)
	}
	finalizeIPNode(idx.root4, nil, maxBytes)
	finalizeIPNode(idx.root6, nil, maxBytes)
	return idx
}

func finalizeIPNode(node *ipNode, inherited []string, maxBytes int) {
	reasons := inherited
	if len(node.own) > 0 {
		own := append([]string(nil), node.own...)
		sort.Strings(own)
		own = sortedUnique(own)
		reasons = MergeSortedReasons(inherited, own)
	}
	node.reasons = reasons
	node.matched = JoinSortedReasons(reasons, maxBytes)
	for i := 0; i < 2; i++ {
		if node.child[i] != nil {
			finalizeIPNode(node.child[i], reasons, maxBytes)
		}
	}
}

func (idx *ipIndex) lookup(ip netip.Addr) ([]string, string) {
	if idx == nil || !ip.IsValid() {
		return nil, ""
	}
	ip = ip.Unmap()
	var node *ipNode
	var data []byte
	if ip.Is4() {
		node = idx.root4
		a := ip.As4()
		data = a[:]
	} else {
		node = idx.root6
		a := ip.As16()
		data = a[:]
	}
	if node == nil {
		return nil, ""
	}
	totalBits := len(data) * 8
	for i := 0; i < totalBits; i++ {
		b := (data[i/8] >> uint(7-i%8)) & 1
		next := node.child[b]
		if next == nil {
			break
		}
		node = next
	}
	return node.reasons, node.matched
}

type prefixSetNode struct {
	child    [2]*prefixSetNode
	terminal bool
}

type prefixSetIndex struct {
	root4 *prefixSetNode
	root6 *prefixSetNode
}

func newPrefixSetIndex(prefixes []netip.Prefix) *prefixSetIndex {
	idx := &prefixSetIndex{root4: &prefixSetNode{}, root6: &prefixSetNode{}}
	for _, raw := range prefixes {
		prefix := NormalizePrefix(raw)
		if !prefix.IsValid() {
			continue
		}
		var root *prefixSetNode
		var data []byte
		if prefix.Addr().Is4() {
			root = idx.root4
			a := prefix.Addr().As4()
			data = a[:]
		} else {
			root = idx.root6
			a := prefix.Addr().As16()
			data = a[:]
		}
		node := root
		for i := 0; i < prefix.Bits(); i++ {
			b := (data[i/8] >> uint(7-i%8)) & 1
			if node.child[b] == nil {
				node.child[b] = &prefixSetNode{}
			}
			node = node.child[b]
		}
		node.terminal = true
	}
	return idx
}

func (idx *prefixSetIndex) matches(ip netip.Addr) bool {
	if idx == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	var node *prefixSetNode
	var data []byte
	if ip.Is4() {
		node = idx.root4
		a := ip.As4()
		data = a[:]
	} else {
		node = idx.root6
		a := ip.As16()
		data = a[:]
	}
	if node == nil {
		return false
	}
	if node.terminal {
		return true
	}
	totalBits := len(data) * 8
	for i := 0; i < totalBits; i++ {
		b := (data[i/8] >> uint(7-i%8)) & 1
		next := node.child[b]
		if next == nil {
			return false
		}
		node = next
		if node.terminal {
			return true
		}
	}
	return false
}
