package acl

import (
	"net/netip"
	"sort"
)

type trieNode[T any] struct {
	child [2]*trieNode[T]
	value T
}

type addrTrie[T any] struct {
	root4 *trieNode[T]
	root6 *trieNode[T]
}

func newAddrTrie[T any]() addrTrie[T] {
	return addrTrie[T]{root4: &trieNode[T]{}, root6: &trieNode[T]{}}
}

func (t addrTrie[T]) rootAndData(addr netip.Addr) (*trieNode[T], [16]byte, int) {
	addr = addr.Unmap()
	if addr.Is4() {
		a := addr.As4()
		var data [16]byte
		data[0], data[1], data[2], data[3] = a[0], a[1], a[2], a[3]
		return t.root4, data, 32
	}
	return t.root6, addr.As16(), 128
}

func bitAt(data *[16]byte, i int) uint8 {
	return (data[i/8] >> uint(7-i%8)) & 1
}

func (t addrTrie[T]) insert(prefix netip.Prefix, update func(*T)) {
	prefix = NormalizePrefix(prefix)
	if !prefix.IsValid() {
		return
	}
	node, data, _ := t.rootAndData(prefix.Addr())
	for i := 0; i < prefix.Bits(); i++ {
		b := bitAt(&data, i)
		if node.child[b] == nil {
			node.child[b] = &trieNode[T]{}
		}
		node = node.child[b]
	}
	update(&node.value)
}

// deepest returns the deepest node reached along addr's bit path.
func (t addrTrie[T]) deepest(addr netip.Addr) *trieNode[T] {
	node, data, totalBits := t.rootAndData(addr)
	if node == nil {
		return nil
	}
	for i := 0; i < totalBits; i++ {
		next := node.child[bitAt(&data, i)]
		if next == nil {
			break
		}
		node = next
	}
	return node
}

// anyNode reports whether any node along addr's bit path satisfies pred.
func (t addrTrie[T]) anyNode(addr netip.Addr, pred func(T) bool) bool {
	node, data, totalBits := t.rootAndData(addr)
	if node == nil {
		return false
	}
	if pred(node.value) {
		return true
	}
	for i := 0; i < totalBits; i++ {
		next := node.child[bitAt(&data, i)]
		if next == nil {
			return false
		}
		node = next
		if pred(node.value) {
			return true
		}
	}
	return false
}

type ipNodeValue struct {
	own     []string
	reasons []string
	matched string
}

type ipIndex struct {
	trie addrTrie[ipNodeValue]
}

func newIPIndex(rules []Rule, maxBytes int) *ipIndex {
	idx := &ipIndex{trie: newAddrTrie[ipNodeValue]()}
	for _, rule := range rules {
		if rule.Kind != KindCIDR || !rule.Prefix.IsValid() {
			continue
		}
		idx.trie.insert(rule.Prefix, func(v *ipNodeValue) {
			v.own = append(v.own, rule.Reasons...)
		})
	}
	finalizeIPNode(idx.trie.root4, nil, maxBytes)
	finalizeIPNode(idx.trie.root6, nil, maxBytes)
	return idx
}

func finalizeIPNode(node *trieNode[ipNodeValue], inherited []string, maxBytes int) {
	reasons := inherited
	if len(node.value.own) > 0 {
		own := append([]string(nil), node.value.own...)
		sort.Strings(own)
		own = sortedUnique(own)
		reasons = MergeSortedReasons(inherited, own)
	}
	node.value.reasons = reasons
	node.value.matched = JoinSortedReasons(reasons, maxBytes)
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
	node := idx.trie.deepest(ip)
	if node == nil {
		return nil, ""
	}
	return node.value.reasons, node.value.matched
}

type prefixSetIndex struct {
	trie addrTrie[bool]
}

func newPrefixSetIndex(prefixes []netip.Prefix) *prefixSetIndex {
	idx := &prefixSetIndex{trie: newAddrTrie[bool]()}
	for _, prefix := range prefixes {
		idx.trie.insert(prefix, func(terminal *bool) { *terminal = true })
	}
	return idx
}

func (idx *prefixSetIndex) matches(ip netip.Addr) bool {
	if idx == nil || !ip.IsValid() {
		return false
	}
	return idx.trie.anyNode(ip, func(terminal bool) bool { return terminal })
}
