package capture

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/pcap"
	"golang.org/x/sys/unix"
)

// bpfSnapLen is the accept length compiled into filters; above any frame
// the ring can deliver, so filters never truncate.
const bpfSnapLen = 262144

// Linux classic BPF ancillary data offsets (SKF_AD_OFF + SKF_AD_VLAN_*).
const (
	skfADVlanTag        = uint32(0xfffff02c)
	skfADVlanTagPresent = uint32(0xfffff030)
	vlanVIDMask         = uint32(0x0fff)
)

// dropAll is a filter that accepts nothing.
var dropAll = []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}

// compileLiveBPFOnFn is overridden in tests to simulate live handle errors.
var compileLiveBPFOnFn = compileLiveBPFOn

// compileBPF compiles a tcpdump expression for link; empty means no filter.
func compileBPF(link layers.LinkType, expr string) ([]unix.SockFilter, error) {
	return compileBPFForInterface("", link, expr, false)
}

// compileBPFForInterface compiles a tcpdump expression for link. Expressions
// are always compiled offline first so syntax and unknown-netmask validation
// stay consistent and non-VLAN filters never open a live pcap handle. On
// Ethernet links, expressions using the "vlan" keyword also compile an
// offloaded branch through a live Linux pcap handle (with 12-bit VID masking)
// and dispatch at runtime on SKF_AD_VLAN_TAG_PRESENT so both offloaded and
// inline VLAN tags match with the right protocol offsets.
func compileBPFForInterface(iface string, link layers.LinkType, expr string, requireLiveVLAN bool) ([]unix.SockFilter, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, nil
	}
	inlineIns, err := pcap.CompileBPFFilter(link, bpfSnapLen, expr)
	if err != nil {
		return nil, fmt.Errorf("BPF %q: %w", expr, err)
	}
	inline := toSockFilters(inlineIns)

	out := inline
	if link == layers.LinkTypeEthernet && usesVLANKeyword(expr) {
		liveIns, liveErr, compileErr := compileLiveBPF(iface, link, expr)
		if compileErr != nil {
			return nil, fmt.Errorf("BPF %q: %w", expr, compileErr)
		}
		if liveIns == nil {
			if requireLiveVLAN {
				return nil, fmt.Errorf("BPF %q: live pcap handle required for VLAN filter: %w", expr, liveErr)
			}
		} else {
			offloaded, err := maskAncillaryVID(toSockFilters(liveIns))
			if err != nil {
				return nil, fmt.Errorf("BPF %q: %w", expr, err)
			}
			out, err = mergeVLANFilter(offloaded, inline)
			if err != nil {
				return nil, fmt.Errorf("BPF %q: %w", expr, err)
			}
		}
	}
	if len(out) > unix.BPF_MAXINSNS {
		return nil, fmt.Errorf("BPF filter has %d instructions, the kernel accepts %d", len(out), unix.BPF_MAXINSNS)
	}
	return out, nil
}

func toSockFilters(ins []pcap.BPFInstruction) []unix.SockFilter {
	out := make([]unix.SockFilter, len(ins))
	for i, in := range ins {
		out[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return out
}

// compileLiveBPF tries to compile expr with an activated Linux pcap handle so
// libpcap enables Linux VLAN offload codegen. It prefers lo to avoid attaching
// a temporary socket to a busy capture interface, and falls back to iface when
// lo is unavailable (such as in an isolated network namespace).
func compileLiveBPF(iface string, link layers.LinkType, expr string) ([]pcap.BPFInstruction, error, error) {
	devs := []string{"lo"}
	if iface != "" && iface != "lo" {
		devs = append(devs, iface)
	}
	var lastOpenErr error
	for _, dev := range devs {
		ins, openErr, compileErr := compileLiveBPFOnFn(dev, link, expr)
		if compileErr != nil {
			return nil, nil, compileErr
		}
		if openErr == nil {
			return ins, nil, nil
		}
		lastOpenErr = openErr
	}
	return nil, lastOpenErr, nil
}

func compileLiveBPFOn(dev string, link layers.LinkType, expr string) ([]pcap.BPFInstruction, error, error) {
	ih, err := pcap.NewInactiveHandle(dev)
	if err != nil {
		return nil, err, nil
	}
	defer ih.CleanUp()
	if err := ih.SetSnapLen(bpfSnapLen); err != nil {
		return nil, err, nil
	}
	if err := ih.SetPromisc(false); err != nil {
		return nil, err, nil
	}
	if err := ih.SetBufferSize(2 * bpfSnapLen); err != nil {
		return nil, err, nil
	}
	h, err := ih.Activate()
	if err != nil {
		return nil, err, nil
	}
	defer h.Close()
	if h.LinkType() != link {
		return nil, fmt.Errorf("pcap link type on %s is %s, want %s", dev, h.LinkType(), link), nil
	}
	ins, err := h.CompileBPFFilter(expr)
	if err != nil {
		return nil, nil, err
	}
	return ins, nil, nil
}

// usesVLANKeyword reports whether expr contains the tcpdump "vlan" keyword as
// a standalone token rather than part of an identifier such as a host name.
func usesVLANKeyword(expr string) bool {
	for i := 0; i < len(expr); {
		for i < len(expr) && !isBPFWordChar(expr[i]) {
			i++
		}
		start := i
		for i < len(expr) && isBPFWordChar(expr[i]) {
			i++
		}
		if expr[start:i] == "vlan" {
			return true
		}
	}
	return false
}

func isBPFWordChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-' || c == '.'
}

// dispatchVLANFilter runs offloaded when SKF_AD_VLAN_TAG_PRESENT is 1 and
// inline otherwise (untagged frames or frames with an inline VLAN header).
func dispatchVLANFilter(offloaded, inline []unix.SockFilter) []unix.SockFilter {
	out := make([]unix.SockFilter, 0, 3+len(offloaded)+len(inline))
	out = append(out,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTagPresent},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 0, K: 1},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: uint32(len(offloaded))},
	)
	out = append(out, offloaded...)
	out = append(out, inline...)
	return out
}

// mergeVLANFilter combines the offloaded and inline BPF programs into a single
// filter dispatched on SKF_AD_VLAN_TAG_PRESENT without duplicating shared
// matching logic. When both programs share an isomorphic suffix whose packet
// offsets differ only by the 4-byte inline VLAN tag, it emits the suffix once
// using a scratch slot for the runtime offset delta (0 offloaded, 4 inline).
func mergeVLANFilter(offloaded, inline []unix.SockFilter) ([]unix.SockFilter, error) {
	if slices.Equal(offloaded, inline) {
		return offloaded, nil
	}
	if specialized, ok, err := specializeVLANAbsent(offloaded); err != nil {
		return nil, err
	} else if ok && slices.Equal(specialized, inline) {
		return offloaded, nil
	}
	merged, err := mergeVLANSuffix(offloaded, inline)
	if err != nil {
		return nil, err
	}
	if merged != nil && len(merged) < 3+len(offloaded)+len(inline) {
		return merged, nil
	}
	return dispatchVLANFilter(offloaded, inline), nil
}

func isVLANTagPresentLoad(in unix.SockFilter) bool {
	if in.K != skfADVlanTagPresent {
		return false
	}
	switch in.Code {
	case unix.BPF_LD | unix.BPF_B | unix.BPF_ABS,
		unix.BPF_LD | unix.BPF_H | unix.BPF_ABS,
		unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
		return true
	default:
		return false
	}
}

// specializeVLANAbsent evaluates prog under SKF_AD_VLAN_TAG_PRESENT == 0 when
// every VLAN-present load is immediately tested by `jeq #1` and the false
// branch does not read A. If the specialized program still references VLAN
// ancillary data, it reports ok=false.
func specializeVLANAbsent(prog []unix.SockFilter) ([]unix.SockFilter, bool, error) {
	liveA, _, err := bpfLiveness(prog)
	if err != nil {
		return nil, false, err
	}
	isTarget := make([]bool, len(prog))
	for i, ins := range prog {
		if ins.Code&0x07 != unix.BPF_JMP {
			continue
		}
		if ins.Code&0xf0 == unix.BPF_JA {
			isTarget[i+1+int(ins.K)] = true
		} else {
			isTarget[i+1+int(ins.Jt)] = true
			isTarget[i+1+int(ins.Jf)] = true
		}
	}

	skipTo := make([]int, len(prog))
	for i := range skipTo {
		skipTo[i] = -1
	}
	found := false
	for i, ins := range prog {
		if !isVLANTagPresentLoad(ins) {
			continue
		}
		if i+1 >= len(prog) || isTarget[i+1] {
			return nil, false, nil
		}
		next := prog[i+1]
		if next.Code != unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K || next.K != 1 {
			return nil, false, nil
		}
		fTarget := i + 2 + int(next.Jf)
		if fTarget >= len(prog) || liveA[fTarget] {
			return nil, false, nil
		}
		skipTo[i] = fTarget
		found = true
	}
	if !found {
		return nil, false, nil
	}

	resolve := func(idx int) int {
		for idx < len(prog) && skipTo[idx] >= 0 {
			idx = skipTo[idx]
		}
		return idx
	}

	reachable := make([]bool, len(prog))
	stack := []int{resolve(0)}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur >= len(prog) || reachable[cur] {
			continue
		}
		reachable[cur] = true
		ins := prog[cur]
		if isVLANTagPresentLoad(ins) || isVLANTagLoad(ins) {
			return nil, false, nil
		}
		switch ins.Code & 0x07 {
		case unix.BPF_RET:
		case unix.BPF_JMP:
			if ins.Code&0xf0 == unix.BPF_JA {
				stack = append(stack, resolve(cur+1+int(ins.K)))
			} else {
				stack = append(stack, resolve(cur+1+int(ins.Jt)), resolve(cur+1+int(ins.Jf)))
			}
		default:
			if cur+1 < len(prog) {
				stack = append(stack, resolve(cur+1))
			}
		}
	}

	kept := make([]int, 0, len(prog))
	oldToOp := make([]int, len(prog))
	for i := range oldToOp {
		oldToOp[i] = -1
	}
	for i, ok := range reachable {
		if ok {
			kept = append(kept, i)
		}
	}
	if len(kept) == 0 {
		return nil, false, nil
	}

	ops := make([]bpfOp, 0, len(kept))
	type pendingJump struct {
		opIdx int
		kind  uint8
		t, f  int
	}
	var jumps []pendingJump
	for pos, idx := range kept {
		oldToOp[idx] = len(ops)
		ins := prog[idx]
		if ins.Code&0x07 == unix.BPF_JMP {
			if ins.Code&0xf0 == unix.BPF_JA {
				jumps = append(jumps, pendingJump{opIdx: len(ops), kind: bpfOpJA, t: resolve(idx + 1 + int(ins.K))})
			} else {
				jumps = append(jumps, pendingJump{
					opIdx: len(ops),
					kind:  bpfOpCond,
					t:     resolve(idx + 1 + int(ins.Jt)),
					f:     resolve(idx + 1 + int(ins.Jf)),
				})
			}
			ops = append(ops, bpfOp{ins: ins})
			continue
		}
		ops = append(ops, bpfOp{ins: ins})
		if canFallThrough(ins) && idx+1 < len(prog) {
			next := resolve(idx + 1)
			if pos+1 >= len(kept) || kept[pos+1] != next {
				jumps = append(jumps, pendingJump{opIdx: len(ops), kind: bpfOpJA, t: next})
				ops = append(ops, bpfOp{kind: bpfOpJA})
			}
		}
	}
	for _, j := range jumps {
		ops[j.opIdx].kind = j.kind
		ops[j.opIdx].targetT = oldToOp[j.t]
		if j.kind == bpfOpCond {
			ops[j.opIdx].targetF = oldToOp[j.f]
		}
	}
	return assembleBPF(ops), true, nil
}

const maxShiftableOffset = uint32(0x80000000)

// suffixInsCompatible reports whether offloaded instruction o and inline
// instruction in can share a single suffix slot, and whether in reads 4 bytes
// further into the frame than o.
func suffixInsCompatible(o, in unix.SockFilter) (shifted bool, ok bool) {
	if o.Code != in.Code || o.Jt != in.Jt || o.Jf != in.Jf {
		return false, false
	}
	if o.K == in.K {
		return false, true
	}
	if o.K >= maxShiftableOffset || in.K != o.K+4 {
		return false, false
	}
	cls := o.Code & 0x07
	mode := o.Code & 0xe0
	switch cls {
	case unix.BPF_LD:
		if mode == unix.BPF_ABS || mode == unix.BPF_IND {
			return true, true
		}
	case unix.BPF_LDX:
		if mode == unix.BPF_MSH && (o.Code&0x18) == unix.BPF_B {
			return true, true
		}
	}
	return false, false
}

func canFallThrough(ins unix.SockFilter) bool {
	cls := ins.Code & 0x07
	return cls != unix.BPF_RET && cls != unix.BPF_JMP
}

func usedScratchSlots(prog []unix.SockFilter) uint16 {
	var used uint16
	for _, ins := range prog {
		switch ins.Code & 0x07 {
		case unix.BPF_ST, unix.BPF_STX:
			if ins.K < 16 {
				used |= 1 << ins.K
			}
		case unix.BPF_LD, unix.BPF_LDX:
			if ins.Code&0xe0 == unix.BPF_MEM && ins.K < 16 {
				used |= 1 << ins.K
			}
		}
	}
	return used
}

func allocScratchSlot(used *uint16) (uint32, bool) {
	for s := uint32(0); s < 16; s++ {
		if *used&(1<<s) == 0 {
			*used |= 1 << s
			return s, true
		}
	}
	return 0, false
}

func insRegEffects(ins unix.SockFilter) (readsA, writesA, readsX, writesX bool) {
	switch ins.Code & 0x07 {
	case unix.BPF_LD:
		writesA = true
		readsX = ins.Code&0xe0 == unix.BPF_IND
	case unix.BPF_LDX:
		writesX = true
	case unix.BPF_ST:
		readsA = true
	case unix.BPF_STX:
		readsX = true
	case unix.BPF_ALU:
		readsA = true
		writesA = true
		if ins.Code&0xf0 != unix.BPF_NEG && ins.Code&0x08 == unix.BPF_X {
			readsX = true
		}
	case unix.BPF_JMP:
		if ins.Code&0xf0 != unix.BPF_JA {
			readsA = true
			if ins.Code&0x08 == unix.BPF_X {
				readsX = true
			}
		}
	case unix.BPF_RET:
		switch ins.Code & 0x18 {
		case unix.BPF_A:
			readsA = true
		case unix.BPF_X:
			readsX = true
		}
	case unix.BPF_MISC:
		switch ins.Code & 0xf8 {
		case unix.BPF_TAX:
			readsA = true
			writesX = true
		case unix.BPF_TXA:
			writesA = true
			readsX = true
		default:
			readsA, readsX = true, true
		}
	default:
		readsA, readsX = true, true
	}
	return readsA, writesA, readsX, writesX
}

// bpfLiveness computes backward register liveness on a forward-only cBPF
// program and validates that all jump targets stay in bounds.
func bpfLiveness(prog []unix.SockFilter) (liveA, liveX []bool, err error) {
	n := len(prog)
	liveA = make([]bool, n)
	liveX = make([]bool, n)
	for i := n - 1; i >= 0; i-- {
		ins := prog[i]
		var outA, outX bool
		switch ins.Code & 0x07 {
		case unix.BPF_RET:
		case unix.BPF_JMP:
			if ins.Code&0xf0 == unix.BPF_JA {
				t := uint64(i) + 1 + uint64(ins.K)
				if t >= uint64(n) {
					return nil, nil, fmt.Errorf("invalid BPF jump target %d", t)
				}
				outA, outX = liveA[t], liveX[t]
			} else {
				t := i + 1 + int(ins.Jt)
				f := i + 1 + int(ins.Jf)
				if t >= n || f >= n {
					return nil, nil, fmt.Errorf("invalid BPF branch targets %d, %d", t, f)
				}
				outA = liveA[t] || liveA[f]
				outX = liveX[t] || liveX[f]
			}
		default:
			if i+1 < n {
				outA, outX = liveA[i+1], liveX[i+1]
			}
		}
		readsA, writesA, readsX, writesX := insRegEffects(ins)
		liveA[i] = readsA || (outA && !writesA)
		liveX[i] = readsX || (outX && !writesX)
	}
	return liveA, liveX, nil
}

func mergeVLANSuffix(off, inl []unix.SockFilter) ([]unix.SockFilter, error) {
	maxS := 0
	limit := min(len(off), len(inl))
	for maxS < limit {
		if _, ok := suffixInsCompatible(off[len(off)-1-maxS], inl[len(inl)-1-maxS]); !ok {
			break
		}
		maxS++
	}
	if maxS == 0 {
		return nil, nil
	}
	offSplit := len(off) - maxS
	inlSplit := len(inl) - maxS
	offSuffix := off[offSplit:]
	inlSuffix := inl[inlSplit:]

	liveA, liveX, err := bpfLiveness(offSuffix)
	if err != nil {
		return nil, err
	}

	shifted := make([]bool, maxS)
	var needDelta, needTmp bool
	for j := 0; j < maxS; j++ {
		s, _ := suffixInsCompatible(offSuffix[j], inlSuffix[j])
		shifted[j] = s
		if !s {
			continue
		}
		needDelta = true
		afterA := j+1 < maxS && liveA[j+1]
		afterX := j+1 < maxS && liveX[j+1]
		switch offSuffix[j].Code & 0x07 {
		case unix.BPF_LD:
			if afterX {
				needTmp = true
			}
		case unix.BPF_LDX:
			if afterA {
				needTmp = true
			}
		}
	}

	used := usedScratchSlots(off) | usedScratchSlots(inl)
	var deltaSlot, tmpSlot uint32
	if needDelta {
		var ok bool
		if deltaSlot, ok = allocScratchSlot(&used); !ok {
			return nil, nil
		}
	}
	if needTmp {
		var ok bool
		if tmpSlot, ok = allocScratchSlot(&used); !ok {
			return nil, nil
		}
	}

	// Track which suffix instructions are entered directly from either prefix so
	// we only elide `ldx M[deltaSlot]` when every incoming path already loaded it.
	externalEntry := make([]bool, maxS)
	if offSplit == 0 || canFallThrough(off[offSplit-1]) {
		externalEntry[0] = true
	}
	if inlSplit == 0 || canFallThrough(inl[inlSplit-1]) {
		externalEntry[0] = true
	}
	markPrefixEntries := func(prog []unix.SockFilter, split int) error {
		for i := 0; i < split; i++ {
			ins := prog[i]
			if ins.Code&0x07 != unix.BPF_JMP {
				continue
			}
			if ins.Code&0xf0 == unix.BPF_JA {
				t := uint64(i) + 1 + uint64(ins.K)
				if t >= uint64(len(prog)) {
					return fmt.Errorf("invalid BPF jump target %d", t)
				}
				if int(t) >= split {
					externalEntry[int(t)-split] = true
				}
			} else {
				t := i + 1 + int(ins.Jt)
				f := i + 1 + int(ins.Jf)
				if t >= len(prog) || f >= len(prog) {
					return fmt.Errorf("invalid BPF branch targets %d, %d", t, f)
				}
				if t >= split {
					externalEntry[t-split] = true
				}
				if f >= split {
					externalEntry[f-split] = true
				}
			}
		}
		return nil
	}
	if err := markPrefixEntries(off, offSplit); err != nil {
		return nil, err
	}
	if err := markPrefixEntries(inl, inlSplit); err != nil {
		return nil, err
	}

	// Forward dataflow: determine when X already holds M[deltaSlot] on entry to j.
	loadDelta := make([]bool, maxS)
	if needDelta {
		hasInEdge := make([]bool, maxS)
		xHolds := make([]bool, maxS)
		for j := range xHolds {
			xHolds[j] = true
		}
		for j := 0; j < maxS; j++ {
			inHolds := !externalEntry[j] && hasInEdge[j] && xHolds[j]
			ins := offSuffix[j]
			afterX := j+1 < maxS && liveX[j+1]
			var outHolds bool
			switch {
			case shifted[j] && ins.Code&0x07 == unix.BPF_LD && ins.Code&0xe0 == unix.BPF_ABS:
				if afterX {
					loadDelta[j] = true
					outHolds = inHolds
				} else {
					loadDelta[j] = !inHolds
					outHolds = true
				}
			case shifted[j] && ins.Code&0x07 == unix.BPF_LD && ins.Code&0xe0 == unix.BPF_IND:
				outHolds = afterX && inHolds
			case shifted[j] && ins.Code&0x07 == unix.BPF_LDX:
				outHolds = false
			default:
				_, _, _, writesX := insRegEffects(ins)
				outHolds = !writesX && inHolds
			}
			switch ins.Code & 0x07 {
			case unix.BPF_RET:
			case unix.BPF_JMP:
				if ins.Code&0xf0 == unix.BPF_JA {
					s := j + 1 + int(ins.K)
					hasInEdge[s] = true
					if !outHolds {
						xHolds[s] = false
					}
				} else {
					for _, s := range []int{j + 1 + int(ins.Jt), j + 1 + int(ins.Jf)} {
						hasInEdge[s] = true
						if !outHolds {
							xHolds[s] = false
						}
					}
				}
			default:
				if j+1 < maxS {
					hasInEdge[j+1] = true
					if !outHolds {
						xHolds[j+1] = false
					}
				}
			}
		}
	}

	ops := make([]bpfOp, 0, 8+offSplit+inlSplit+maxS)
	ops = append(ops,
		bpfOp{ins: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTagPresent}},
		bpfOp{ins: unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1}, kind: bpfOpCond},
	)

	offEntry := len(ops)
	if needDelta {
		ops = append(ops,
			bpfOp{ins: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_IMM, K: 0}},
			bpfOp{ins: unix.SockFilter{Code: unix.BPF_ST, K: deltaSlot}},
		)
	}
	offToOp := make([]int, offSplit)
	for i := 0; i < offSplit; i++ {
		offToOp[i] = len(ops)
		ops = append(ops, bpfOp{ins: off[i]})
	}
	offFallthroughIdx := -1
	if offSplit == 0 || canFallThrough(off[offSplit-1]) {
		offFallthroughIdx = len(ops)
		ops = append(ops, bpfOp{kind: bpfOpJA})
	}

	inlEntry := len(ops)
	if needDelta {
		ops = append(ops,
			bpfOp{ins: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_IMM, K: 4}},
			bpfOp{ins: unix.SockFilter{Code: unix.BPF_ST, K: deltaSlot}},
		)
	}
	inlToOp := make([]int, inlSplit)
	for i := 0; i < inlSplit; i++ {
		inlToOp[i] = len(ops)
		ops = append(ops, bpfOp{ins: inl[i]})
	}

	suffixToOp := make([]int, maxS)
	for j := 0; j < maxS; j++ {
		suffixToOp[j] = len(ops)
		ins := offSuffix[j]
		if !shifted[j] {
			ops = append(ops, bpfOp{ins: ins})
			continue
		}
		afterA := j+1 < maxS && liveA[j+1]
		afterX := j+1 < maxS && liveX[j+1]
		switch ins.Code & 0x07 {
		case unix.BPF_LD:
			if ins.Code&0xe0 == unix.BPF_ABS {
				if afterX {
					ops = append(ops, bpfOp{ins: unix.SockFilter{Code: unix.BPF_STX, K: tmpSlot}})
				}
				if loadDelta[j] {
					ops = append(ops, bpfOp{ins: unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_W | unix.BPF_MEM, K: deltaSlot}})
				}
				ops = append(ops, bpfOp{ins: unix.SockFilter{Code: (ins.Code &^ 0xe0) | unix.BPF_IND, K: ins.K}})
				if afterX {
					ops = append(ops, bpfOp{ins: unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_W | unix.BPF_MEM, K: tmpSlot}})
				}
			} else {
				// Shifted BPF_IND: compute X + delta into X without changing
				// the semantic value of X for later instructions.
				if afterX {
					ops = append(ops, bpfOp{ins: unix.SockFilter{Code: unix.BPF_STX, K: tmpSlot}})
				}
				ops = append(ops,
					bpfOp{ins: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_MEM, K: deltaSlot}},
					bpfOp{ins: unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_ADD | unix.BPF_X}},
					bpfOp{ins: unix.SockFilter{Code: unix.BPF_MISC | unix.BPF_TAX}},
					bpfOp{ins: ins},
				)
				if afterX {
					ops = append(ops, bpfOp{ins: unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_W | unix.BPF_MEM, K: tmpSlot}})
				}
			}
		case unix.BPF_LDX:
			// Shifted BPF_MSH: compute X = 4 * (P[delta + K] & 0xf).
			if afterA {
				ops = append(ops, bpfOp{ins: unix.SockFilter{Code: unix.BPF_ST, K: tmpSlot}})
			}
			ops = append(ops,
				bpfOp{ins: unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_W | unix.BPF_MEM, K: deltaSlot}},
				bpfOp{ins: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_IND, K: ins.K}},
				bpfOp{ins: unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf}},
				bpfOp{ins: unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_LSH | unix.BPF_K, K: 2}},
				bpfOp{ins: unix.SockFilter{Code: unix.BPF_MISC | unix.BPF_TAX}},
			)
			if afterA {
				ops = append(ops, bpfOp{ins: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_MEM, K: tmpSlot}})
			}
		}
	}

	ops[1].targetT = offEntry
	ops[1].targetF = inlEntry
	if offFallthroughIdx >= 0 {
		ops[offFallthroughIdx].targetT = suffixToOp[0]
	}

	wirePrefix := func(prog []unix.SockFilter, split int, prefixToOp []int) {
		for i := 0; i < split; i++ {
			ins := prog[i]
			if ins.Code&0x07 != unix.BPF_JMP {
				continue
			}
			k := prefixToOp[i]
			mapTarget := func(t int) int {
				if t < split {
					return prefixToOp[t]
				}
				return suffixToOp[t-split]
			}
			if ins.Code&0xf0 == unix.BPF_JA {
				ops[k].kind = bpfOpJA
				ops[k].targetT = mapTarget(i + 1 + int(ins.K))
			} else {
				ops[k].kind = bpfOpCond
				ops[k].targetT = mapTarget(i + 1 + int(ins.Jt))
				ops[k].targetF = mapTarget(i + 1 + int(ins.Jf))
			}
		}
	}
	wirePrefix(off, offSplit, offToOp)
	wirePrefix(inl, inlSplit, inlToOp)
	for j, ins := range offSuffix {
		if ins.Code&0x07 != unix.BPF_JMP {
			continue
		}
		k := suffixToOp[j]
		if ins.Code&0xf0 == unix.BPF_JA {
			ops[k].kind = bpfOpJA
			ops[k].targetT = suffixToOp[j+1+int(ins.K)]
		} else {
			ops[k].kind = bpfOpCond
			ops[k].targetT = suffixToOp[j+1+int(ins.Jt)]
			ops[k].targetF = suffixToOp[j+1+int(ins.Jf)]
		}
	}

	return assembleBPF(ops), nil
}

func isVLANTagLoad(in unix.SockFilter) bool {
	if in.K != skfADVlanTag {
		return false
	}
	switch in.Code {
	case unix.BPF_LD | unix.BPF_B | unix.BPF_ABS,
		unix.BPF_LD | unix.BPF_H | unix.BPF_ABS,
		unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
		return true
	default:
		return false
	}
}

func isVIDMask(in unix.SockFilter) bool {
	return in.Code == unix.BPF_ALU|unix.BPF_AND|unix.BPF_K && in.K == vlanVIDMask
}

func alreadyMasksVID(in []unix.SockFilter, idx int) bool {
	if idx+1 >= len(in) {
		return false
	}
	next := in[idx+1]
	if isVIDMask(next) {
		return true
	}
	if next.Code == unix.BPF_JMP|unix.BPF_JA {
		target := uint64(idx) + 2 + uint64(next.K)
		if target < uint64(len(in)) && isVIDMask(in[target]) {
			return true
		}
	}
	return false
}

const (
	bpfOpPlain = iota
	bpfOpJA
	bpfOpCond
)

type bpfOp struct {
	ins     unix.SockFilter
	kind    uint8
	targetT int
	targetF int
}

// maskAncillaryVID inserts `and #0x0fff` after every load of SKF_AD_VLAN_TAG
// that does not already mask off PCP/DEI bits, recalculating jump offsets and
// relaxing any conditional branch whose relative jump exceeds 255.
func maskAncillaryVID(in []unix.SockFilter) ([]unix.SockFilter, error) {
	needPatch := false
	for i, ins := range in {
		if isVLANTagLoad(ins) && !alreadyMasksVID(in, i) {
			needPatch = true
			break
		}
	}
	if !needPatch {
		return in, nil
	}

	oldToOp := make([]int, len(in))
	ops := make([]bpfOp, 0, len(in)+4)
	for i, ins := range in {
		oldToOp[i] = len(ops)
		ops = append(ops, bpfOp{ins: ins})
		if isVLANTagLoad(ins) && !alreadyMasksVID(in, i) {
			ops = append(ops, bpfOp{
				ins: unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: vlanVIDMask},
			})
		}
	}

	for i, ins := range in {
		if ins.Code&0x07 != unix.BPF_JMP {
			continue
		}
		k := oldToOp[i]
		if ins.Code&0xf0 == unix.BPF_JA {
			t := uint64(i) + 1 + uint64(ins.K)
			if t >= uint64(len(in)) {
				return nil, fmt.Errorf("invalid BPF jump target %d", t)
			}
			ops[k].kind = bpfOpJA
			ops[k].targetT = oldToOp[int(t)]
		} else {
			t := i + 1 + int(ins.Jt)
			f := i + 1 + int(ins.Jf)
			if t >= len(in) || f >= len(in) {
				return nil, fmt.Errorf("invalid BPF branch targets %d, %d", t, f)
			}
			ops[k].kind = bpfOpCond
			ops[k].targetT = oldToOp[t]
			ops[k].targetF = oldToOp[f]
		}
	}

	return assembleBPF(ops), nil
}

// assembleBPF resolves symbolic jump targets in ops and relaxes any conditional
// branch whose relative distance exceeds 255 using unconditional JA trampolines.
func assembleBPF(ops []bpfOp) []unix.SockFilter {
	widths := make([]int, len(ops))
	for i := range widths {
		widths[i] = 1
	}
	pos := make([]int, len(ops)+1)
	for {
		pos[0] = 0
		for i, w := range widths {
			pos[i+1] = pos[i] + w
		}
		changed := false
		for i, op := range ops {
			if op.kind != bpfOpCond {
				continue
			}
			relT := pos[op.targetT] - (pos[i] + 1)
			relF := pos[op.targetF] - (pos[i] + 1)
			w := 1
			switch {
			case relT > 255 && relF > 255:
				w = 3
			case relT > 255 || relF > 255:
				w = 2
			}
			if w > widths[i] {
				widths[i] = w
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	out := make([]unix.SockFilter, 0, pos[len(ops)])
	for i, op := range ops {
		switch op.kind {
		case bpfOpPlain:
			out = append(out, op.ins)
		case bpfOpJA:
			ins := op.ins
			ins.Code = unix.BPF_JMP | unix.BPF_JA
			ins.Jt, ins.Jf = 0, 0
			ins.K = uint32(pos[op.targetT] - (pos[i] + 1))
			out = append(out, ins)
		case bpfOpCond:
			relT := pos[op.targetT] - (pos[i] + 1)
			relF := pos[op.targetF] - (pos[i] + 1)
			switch widths[i] {
			case 1:
				ins := op.ins
				ins.Jt = uint8(relT)
				ins.Jf = uint8(relF)
				out = append(out, ins)
			case 2:
				ins := op.ins
				if relT > 255 {
					ins.Jt = 0
					ins.Jf = uint8(relF)
					out = append(out, ins, unix.SockFilter{
						Code: unix.BPF_JMP | unix.BPF_JA,
						K:    uint32(pos[op.targetT] - (pos[i] + 2)),
					})
				} else {
					ins.Jt = uint8(relT)
					ins.Jf = 0
					out = append(out, ins, unix.SockFilter{
						Code: unix.BPF_JMP | unix.BPF_JA,
						K:    uint32(pos[op.targetF] - (pos[i] + 2)),
					})
				}
			case 3:
				ins := op.ins
				ins.Jt = 0
				ins.Jf = 1
				out = append(out,
					ins,
					unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: uint32(pos[op.targetT] - (pos[i] + 2))},
					unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: uint32(pos[op.targetF] - (pos[i] + 3))},
				)
			}
		}
	}
	return out
}

// CheckBPF reports whether expr compiles for iface. An interface whose link
// type is unknown counts as Ethernet; Open reports what is wrong with it.
func CheckBPF(iface, expr string) error {
	link, err := interfaceLink(iface)
	if err != nil {
		link = layers.LinkTypeEthernet
	}
	_, err = compileBPFForInterface(iface, link, expr, false)
	return err
}

func (r *ring) setFilter(f []unix.SockFilter) error {
	r.fdMu.Lock()
	defer r.fdMu.Unlock()
	if r.fd < 0 {
		return errors.New("capture closed")
	}
	if f == nil {
		err := unix.SetsockoptInt(r.fd, unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	return unix.SetsockoptSockFprog(r.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
}

// SetBPF replaces the filter on every core's socket while capture runs;
// an empty expression removes it. The kernel swaps each socket's filter
// atomically, so no frame is seen unfiltered. If a core fails, the ones
// already changed get their previous filter back. Calls must not overlap.
func (e *Engine) SetBPF(expr string) error {
	if len(e.rings) == 0 {
		return errors.New("capture closed")
	}
	iface := e.iface
	if e.rings[0].ifindex > 0 {
		if cur, err := net.InterfaceByIndex(e.rings[0].ifindex); err == nil && cur.Name != "" {
			iface = cur.Name
		}
	}
	f, err := compileBPFForInterface(iface, e.rings[0].link, expr, e.iface != "")
	if err != nil {
		return err
	}
	for i, r := range e.rings {
		if err := r.setFilter(f); err != nil {
			errs := []error{fmt.Errorf("core %d: %w", i, err)}
			for j, r := range e.rings[:i] {
				if err := r.setFilter(e.filter); err != nil {
					errs = append(errs, fmt.Errorf("core %d: restore filter: %w", j, err))
				}
			}
			return errors.Join(errs...)
		}
	}
	e.filter = f
	return nil
}
