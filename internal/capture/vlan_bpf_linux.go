package capture

import (
	"errors"
	"slices"

	"golang.org/x/sys/unix"
)

// Linux classic BPF ancillary data offsets (SKF_AD_OFF + SKF_AD_*).
const (
	skfADOff            = uint32(0xfffff000)
	skfADPktType        = uint32(0xfffff004)
	skfADVlanTag        = uint32(0xfffff02c)
	skfADVlanTagPresent = uint32(0xfffff030)
	vlanVIDMask         = uint32(0x0fff)
	vlanHeaderLen       = 4
)

// bpfNode is an instruction with explicit successors: next is the following
// instruction, or the target when a jump's condition holds, and other the
// target when it does not. Unconditional jumps exist only as edges.
type bpfNode struct {
	ins         unix.SockFilter
	next, other int
}

func (n bpfNode) isRet() bool  { return n.ins.Code&0x07 == unix.BPF_RET }
func (n bpfNode) isCond() bool { return n.ins.Code&0x07 == unix.BPF_JMP }

// parseBPF turns a program into nodes. Every load of SKF_AD_VLAN_TAG is
// followed by a mask, since libpcap compares it with the VID although it
// carries PCP and DEI as well.
func parseBPF(prog []unix.SockFilter) ([]bpfNode, error) {
	isJA := func(i int) bool { return prog[i].Code == unix.BPF_JMP|unix.BPF_JA }
	isTag := func(i int) bool {
		return prog[i].Code&0xe7 == unix.BPF_LD|unix.BPF_ABS && prog[i].K == skfADVlanTag
	}
	pos := make([]int, len(prog))
	n := 0
	for i := range prog {
		pos[i] = n
		if !isJA(i) {
			n++
		}
		if isTag(i) {
			n++
		}
	}
	var bad bool
	target := func(i, off int) int {
		for i += 1 + off; i < len(prog); i += 1 + int(prog[i].K) {
			if !isJA(i) {
				return pos[i]
			}
		}
		bad = true
		return 0
	}
	out := make([]bpfNode, 0, n)
	for i, ins := range prog {
		if isJA(i) {
			continue
		}
		node := bpfNode{ins: ins}
		switch {
		case node.isRet():
		case node.isCond():
			node.next, node.other = target(i, int(ins.Jt)), target(i, int(ins.Jf))
		case isTag(i):
			out = append(out, bpfNode{ins: ins, next: len(out) + 1})
			node.ins = unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: vlanVIDMask}
			node.next = target(i, 0)
		default:
			node.next = target(i, 0)
		}
		out = append(out, node)
	}
	if bad || len(out) == 0 {
		return nil, errors.New("malformed BPF program")
	}
	return out, nil
}

// regUse reports which registers an instruction reads and writes.
func regUse(ins unix.SockFilter) (readsA, writesA, readsX, writesX bool) {
	srcX := ins.Code&0x08 == unix.BPF_X
	switch ins.Code & 0x07 {
	case unix.BPF_LD:
		return false, true, ins.Code&0xe0 == unix.BPF_IND, false
	case unix.BPF_LDX:
		return false, false, false, true
	case unix.BPF_ST:
		return true, false, false, false
	case unix.BPF_STX:
		return false, false, true, false
	case unix.BPF_ALU:
		return true, true, srcX, false
	case unix.BPF_JMP:
		return true, false, srcX, false
	case unix.BPF_RET:
		return ins.Code&0x18 == unix.BPF_A, false, false, false
	default: // BPF_MISC
		if ins.Code&0xf8 == unix.BPF_TXA {
			return false, true, true, false
		}
		return true, false, false, true
	}
}

// liveRegs reports whether A and X are read at or after each node before
// being overwritten.
func liveRegs(p []bpfNode) (liveA, liveX []bool) {
	liveA, liveX = make([]bool, len(p)), make([]bool, len(p))
	for i := len(p) - 1; i >= 0; i-- {
		n := p[i]
		var a, x bool
		if !n.isRet() {
			a, x = liveA[n.next], liveX[n.next]
		}
		if n.isCond() {
			a, x = a || liveA[n.other], x || liveX[n.other]
		}
		readsA, writesA, readsX, writesX := regUse(n.ins)
		liveA[i] = readsA || a && !writesA
		liveX[i] = readsX || x && !writesX
	}
	return liveA, liveX
}

// freeScratch returns two scratch memory slots neither program uses.
func freeScratch(progs ...[]bpfNode) (slots [2]uint32, ok bool) {
	var used [unix.BPF_MEMWORDS]bool
	for _, p := range progs {
		for _, n := range p {
			switch class := n.ins.Code & 0x07; {
			case class == unix.BPF_ST, class == unix.BPF_STX,
				class <= unix.BPF_LDX && n.ins.Code&0xe0 == unix.BPF_MEM:
				used[n.ins.K%unix.BPF_MEMWORDS] = true
			}
		}
	}
	found := 0
	for s := range used {
		if !used[s] && found < len(slots) {
			slots[found] = uint32(s)
			found++
		}
	}
	return slots, found == len(slots)
}

type matchKind uint16

const (
	matchNone    matchKind = iota
	matchShifted           // the inline load reads vlanHeaderLen further
	matchExact
)

// alignBPF picks the nodes of a and b to share: pairs[i] is the index in b
// matched with a[i], or -1. Matches never cross, so sharing them keeps every
// jump forward. It is a longest common subsequence preferring exact matches.
func alignBPF(a, b []bpfNode, match func(i, j int) matchKind) []int {
	pairs := make([]int, len(a))
	for i := range pairs {
		pairs[i] = -1
	}
	lo := 0
	for lo < len(a) && lo < len(b) && match(lo, lo) == matchExact {
		pairs[lo] = lo
		lo++
	}
	endA, endB := len(a), len(b)
	for endA > lo && endB > lo && match(endA-1, endB-1) != matchNone {
		endA--
		endB--
		pairs[endA] = endB
	}
	w := endB - lo + 1
	score := make([]uint16, (endA-lo+1)*w)
	at := func(i, j int) *uint16 { return &score[(i-lo)*w+j-lo] }
	for i := endA - 1; i >= lo; i-- {
		for j := endB - 1; j >= lo; j-- {
			best := max(*at(i+1, j), *at(i, j+1))
			if k := match(i, j); k != matchNone {
				best = max(best, *at(i+1, j+1)+uint16(k))
			}
			*at(i, j) = best
		}
	}
	for i, j := lo, lo; i < endA && j < endB; {
		k := match(i, j)
		switch {
		case k != matchNone && *at(i, j) == *at(i+1, j+1)+uint16(k):
			pairs[i] = j
			i++
			j++
		case *at(i, j) == *at(i+1, j):
			i++
		default:
			j++
		}
	}
	return pairs
}

// mergeVLANFilter combines the program for frames whose VLAN tag was offloaded
// with the one for all other frames. Instructions the two have in common are
// emitted once; where their paths part, the merged program branches on
// SKF_AD_VLAN_TAG_PRESENT. Shared loads that lie behind an inline tag add an
// offset kept in scratch memory.
func mergeVLANFilter(offloaded, inline []unix.SockFilter) ([]unix.SockFilter, error) {
	a, err := parseBPF(offloaded)
	if err != nil {
		return nil, err
	}
	b, err := parseBPF(inline)
	if err != nil {
		return nil, err
	}
	liveAa, liveXa := liveRegs(a)
	liveAb, liveXb := liveRegs(b)
	slots, haveSlots := freeScratch(a, b)
	shiftSlot, saveSlot := slots[0], slots[1]

	match := func(i, j int) matchKind {
		x, y := a[i], b[j]
		switch {
		case !haveSlots || x.ins.Code != y.ins.Code:
			return matchNone
		case x.ins.K == y.ins.K:
			return matchExact
		case x.ins.Code&0xe7 == unix.BPF_LD|unix.BPF_ABS && x.ins.K < skfADOff-vlanHeaderLen &&
			y.ins.K == x.ins.K+vlanHeaderLen && !liveXa[x.next] && !liveXb[y.next]:
			return matchShifted // free to clobber X
		}
		return matchNone
	}
	pairs := alignBPF(a, b, match)

	// Lay out both programs in order; -1 marks a node only one of them has.
	type item struct{ a, b int }
	var items []item
	itemA, itemB := make([]int, len(a)), make([]int, len(b))
	j := 0
	addB := func(end int) {
		for ; j < end; j++ {
			itemB[j] = len(items)
			items = append(items, item{-1, j})
		}
	}
	shifts := false
	for i, p := range pairs {
		if p >= 0 {
			addB(p)
			itemB[p] = len(items)
			shifts = shifts || match(i, p) == matchShifted
			j++
		}
		itemA[i] = len(items)
		items = append(items, item{i, p})
	}
	addB(len(b))

	// A fork is where shared code continues at different items. It goes right
	// before the first of them, which is behind everything that leads there.
	forks := make([][]item, len(items))
	forkAt := map[item]int{} // node index once emitted
	need := func(i, j int) {
		t := item{i, j}
		if _, ok := forkAt[t]; !ok && itemA[i] != itemB[j] {
			forkAt[t] = 0
			first := min(itemA[i], itemB[j])
			forks[first] = append(forks[first], t)
		}
	}
	need(0, 0)
	for _, it := range items {
		if it.a < 0 || it.b < 0 || a[it.a].isRet() {
			continue
		}
		need(a[it.a].next, b[it.b].next)
		if a[it.a].isCond() {
			need(a[it.a].other, b[it.b].other)
		}
	}

	// Successors of emitted nodes are resolved last, once positions are known.
	type edge struct{ next, other func() int }
	var out []bpfNode
	var edges []edge
	itemAt := make([]int, len(items))
	emit := func(ins unix.SockFilter, next, other func() int) {
		out = append(out, bpfNode{ins: ins})
		edges = append(edges, edge{next, other})
	}
	seq := func(ins unix.SockFilter) {
		n := len(out) + 1
		emit(ins, func() int { return n }, nil)
	}
	to := func(i, j int) func() int {
		return func() int {
			switch {
			case i < 0:
				return itemAt[itemB[j]]
			case j < 0 || itemA[i] == itemB[j]:
				return itemAt[itemA[i]]
			}
			return forkAt[item{i, j}]
		}
	}
	loadPresent := unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTagPresent}
	loadSaved := unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_MEM, K: saveSlot}

	if shifts { // M[shiftSlot] = present ? 0 : vlanHeaderLen
		seq(loadPresent)
		seq(unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_SUB | unix.BPF_K, K: 1})
		seq(unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: vlanHeaderLen})
		emit(unix.SockFilter{Code: unix.BPF_ST, K: shiftSlot}, to(0, 0), nil)
	}
	for k, it := range items {
		for _, t := range forks[k] {
			forkAt[t] = len(out)
			restoreA, restoreB := liveAa[t.a], liveAb[t.b]
			if !haveSlots { // only the entry forks, where A holds nothing
				restoreA, restoreB = false, false
			}
			if restoreA || restoreB {
				seq(unix.SockFilter{Code: unix.BPF_ST, K: saveSlot})
			}
			seq(loadPresent)
			toA, toB := to(t.a, -1), to(-1, t.b)
			at := len(out) + 1
			if restoreA {
				toA = func() int { return at }
			}
			if restoreB {
				atB := at
				if restoreA {
					atB++
				}
				toB = func() int { return atB }
			}
			emit(unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1}, toA, toB)
			if restoreA {
				emit(loadSaved, to(t.a, -1), nil)
			}
			if restoreB {
				emit(loadSaved, to(-1, t.b), nil)
			}
		}
		itemAt[k] = len(out)
		n := bpfNode{next: -1, other: -1}
		nb := n
		if it.a >= 0 {
			n = a[it.a]
		}
		if it.b >= 0 {
			nb = b[it.b]
		}
		nextA, nextB, otherA, otherB := n.next, nb.next, n.other, nb.other
		if it.a < 0 {
			n = nb
		}
		ins := n.ins
		if it.a >= 0 && it.b >= 0 && match(it.a, it.b) == matchShifted {
			seq(unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_W | unix.BPF_MEM, K: shiftSlot})
			ins.Code = ins.Code&^0xe0 | unix.BPF_IND
		}
		switch {
		case n.isRet():
			emit(ins, nil, nil)
		case n.isCond():
			emit(ins, to(nextA, nextB), to(otherA, otherB))
		default:
			emit(ins, to(nextA, nextB), nil)
		}
	}
	for i, e := range edges {
		if e.next != nil {
			out[i].next = e.next()
		}
		if e.other != nil {
			out[i].other = e.other()
		}
	}
	return assembleBPF(out), nil
}

// assembleBPF lays nodes out in order, adding unconditional jumps where a node
// does not continue at the following one or a branch is out of 8-bit range.
// Branches to the same far target share a jump when they can reach it, which
// keeps long address lists shorter than libpcap's own output.
func assembleBPF(p []bpfNode) []unix.SockFilter {
	// All jumps go forward, so building from the end knows every distance.
	// Positions count instructions from the end of the program.
	rev := make([]unix.SockFilter, 0, 2*len(p))
	pos := make([]int, len(p))
	jumpTo := map[int]int{} // target node to position of the nearest jump there
	jump := func(to int) int {
		rev = append(rev, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: uint32(len(rev) - pos[to])})
		jumpTo[to] = len(rev)
		return len(rev)
	}
	reach := func(to int) int {
		const far = 255 - 1 // the other branch may still insert a jump
		if len(rev)-pos[to] <= far {
			return pos[to]
		}
		if at, ok := jumpTo[to]; ok && len(rev)-at <= far {
			return at
		}
		return jump(to)
	}
	for i := len(p) - 1; i >= 0; i-- {
		n := p[i]
		ins := n.ins
		switch {
		case n.isRet():
		case n.isCond():
			next, other := reach(n.next), reach(n.other)
			ins.Jt, ins.Jf = uint8(len(rev)-next), uint8(len(rev)-other)
		case n.next != i+1:
			jump(n.next)
		}
		rev = append(rev, ins)
		pos[i] = len(rev)
	}
	slices.Reverse(rev)
	return rev
}
