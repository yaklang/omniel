package capture

import (
	"errors"
	"fmt"
	"net"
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
			out = dispatchVLANFilter(offloaded, inline)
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
	return out, nil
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
