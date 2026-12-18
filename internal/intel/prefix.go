package intel

import (
	"math/bits"
	"net/netip"
)

// Compressed binary trie. Only branching points and listed prefixes need
// nodes, even for sparse IPv6 feeds. Exact IPs use a separate hash table.
type prefixNode struct {
	prefix netip.Prefix
	child  [2]*prefixNode
	head   *entry
}

func bit(a [16]byte, n int) byte {
	return (a[n/8] >> (7 - n%8)) & 1
}

func addPrefix(root **prefixNode, p netip.Prefix, e *entry) {
	a := p.Addr().As16()
	offset := 128 - p.Addr().BitLen()
	for *root != nil {
		n := *root
		b := n.prefix.Addr().As16()
		common := min(p.Bits(), n.prefix.Bits())
		for j := offset / 8; j < len(a); j++ {
			if a[j] != b[j] {
				common = min(common, j*8-offset+bits.LeadingZeros8(a[j]^b[j]))
				break
			}
		}
		if common < n.prefix.Bits() {
			parent := &prefixNode{prefix: netip.PrefixFrom(p.Addr(), common).Masked()}
			parent.child[bit(b, offset+common)] = n
			*root, n = parent, parent
		}
		if common == p.Bits() {
			e.next, n.head = n.head, e
			return
		}
		root = &n.child[bit(a, offset+common)]
	}
	*root = &prefixNode{prefix: p, head: e}
}
