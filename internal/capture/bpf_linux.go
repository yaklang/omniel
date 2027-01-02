package capture

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/pcap"
	"golang.org/x/sys/unix"
)

// bpfSnapLen is the accept length compiled into filters; above any frame
// the ring can deliver, so filters never truncate.
const bpfSnapLen = 262144

// dropAll is a filter that accepts nothing.
var dropAll = bpfFilter{prog: []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}}

// bpfFilter is a compiled filter; a nil prog accepts everything.
type bpfFilter struct {
	prog []unix.SockFilter
	// loose is set for merged VLAN programs: a shorter program that accepts
	// everything prog does, see acceptOffloaded.
	loose []unix.SockFilter
}

// compileLiveBPFOnFn is overridden in tests to simulate live handle errors.
var compileLiveBPFOnFn = compileLiveBPFOn

// compileBPF compiles a tcpdump expression for link; empty means no filter.
func compileBPF(link layers.LinkType, expr string) ([]unix.SockFilter, error) {
	f, err := compileBPFForInterface("", link, expr, false)
	return f.prog, err
}

// linuxDLTRaw is Linux libpcap's DLT_RAW; layers.LinkTypeRaw (101) is the
// PCAP file format LINKTYPE_RAW value, which pcap_open_dead rejects on Linux.
const linuxDLTRaw = layers.LinkType(12)

func pcapLinkType(link layers.LinkType) layers.LinkType {
	if link == layers.LinkTypeRaw {
		return linuxDLTRaw
	}
	return link
}

// compileBPFForInterface compiles a tcpdump expression for link. Expressions
// are always compiled offline first so syntax and unknown-netmask validation
// stay consistent and non-VLAN filters never open a live pcap handle. On
// Ethernet links, expressions using the "vlan" keyword are also compiled for
// frames whose tag was offloaded, through a live Linux pcap handle, and both
// programs are merged into one that handles either kind of frame.
//
// The merged program may be longer than the kernel takes; ring.setFilter then
// applies it in user space.
func compileBPFForInterface(iface string, link layers.LinkType, expr string, requireLiveVLAN bool) (bpfFilter, error) {
	if strings.TrimSpace(expr) == "" {
		return bpfFilter{}, nil
	}
	ins, err := pcap.CompileBPFFilter(pcapLinkType(link), bpfSnapLen, expr)
	if err != nil {
		return bpfFilter{}, fmt.Errorf("BPF %q: %w", expr, err)
	}
	if len(ins) > unix.BPF_MAXINSNS {
		return bpfFilter{}, fmt.Errorf("BPF filter has %d instructions, the kernel accepts %d", len(ins), unix.BPF_MAXINSNS)
	}
	inline := toSockFilters(ins)
	if link != layers.LinkTypeEthernet || !usesVLANKeyword(expr) {
		return bpfFilter{prog: inline}, nil
	}
	live, openErr, err := compileLiveBPF(iface, link, expr)
	if err != nil {
		return bpfFilter{}, fmt.Errorf("BPF %q: %w", expr, err)
	}
	if openErr != nil {
		if requireLiveVLAN {
			return bpfFilter{}, fmt.Errorf("BPF %q: live pcap handle required for VLAN filter: %w", expr, openErr)
		}
		return bpfFilter{prog: inline}, nil
	}
	merged, err := mergeVLANFilter(toSockFilters(live), inline)
	if err != nil {
		return bpfFilter{}, fmt.Errorf("BPF %q: %w", expr, err)
	}
	if len(merged) > unix.BPF_MAXINSNS {
		if err := checkJudgeBPF(merged); err != nil {
			return bpfFilter{}, fmt.Errorf("BPF %q: %w", expr, err)
		}
	}
	return bpfFilter{prog: merged, loose: acceptOffloaded(inline)}, nil
}

// acceptOffloaded extends an offline program to accept every frame whose VLAN
// tag was offloaded, which the program itself cannot judge.
func acceptOffloaded(inline []unix.SockFilter) []unix.SockFilter {
	return append([]unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTagPresent},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
	}, inline...)
}

// attachFilter fails with ENOMEM when the kernel has no room for f, whether by
// its instruction limit or by the socket's filter memory.
func attachFilter(fd int, f []unix.SockFilter) error {
	if len(f) > unix.BPF_MAXINSNS {
		return unix.ENOMEM
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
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

func (r *ring) attach(f []unix.SockFilter) error {
	r.fdMu.Lock()
	defer r.fdMu.Unlock()
	if r.fd < 0 || r.draining {
		return errors.New("capture closed")
	}
	if f == nil {
		err := unix.SetsockoptInt(r.fd, unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	return attachFilter(r.fd, f)
}

// setFilter replaces the filter, or keeps the current one on error. The kernel
// limits filter memory per socket (net.core.optmem_max) and counts the old
// filter until the new one is in. When the two do not fit together, the old
// one is detached first and a judge picks the frames in user space, so each
// frame is still held to the filter in effect when it arrived. The judge also
// stays when the kernel has no room for the new program even by itself.
func (r *ring) setFilter(f bpfFilter) error {
	before := r.judge.Load()
	if before != nil {
		if err := checkJudgeBPF(f.prog); err != nil {
			return err
		}
		r.judge.Store(before.start(f.prog))
	}
	kernel, err := f.prog, r.attach(f.prog)
	exact, detached := true, false
	if errors.Is(err, unix.ENOMEM) {
		if before == nil {
			if err := checkJudgeBPF(r.filter.prog); err != nil {
				return err
			}
			if err := checkJudgeBPF(f.prog); err != nil {
				return err
			}
			// Frames from before the current filter are trusted. Let those still
			// in the kernel pass its filter before that is detached.
			time.Sleep(time.Until(r.attached.Add(filterSettle)))
			before = newJudge(r.filter.prog, r.attached)
			r.judge.Store(before.start(f.prog))
		}
		if derr := r.attach(nil); derr != nil {
			err = derr
		} else {
			detached = true
			err = r.attach(f.prog)
			if f.loose != nil && errors.Is(err, unix.ENOMEM) {
				exact = false
				kernel, err = f.loose, r.attach(f.loose)
				if errors.Is(err, unix.ENOMEM) {
					kernel, err = nil, nil // the judge does it all
				}
			}
		}
	}
	if err != nil {
		if detached {
			if rerr := r.attach(r.kernel); rerr != nil {
				err = errors.Join(err, fmt.Errorf("restore filter: %w", rerr))
			}
		}
		if before != nil {
			r.judge.Store(before.resume())
		}
		return err
	}
	r.filter, r.kernel, r.exact, r.attached = f, kernel, exact, time.Now()
	if j := r.judge.Load(); j != nil {
		r.judge.Store(j.finish(exact))
	}
	return nil
}

// filterSettle is the least time between attaching a filter and detaching it.
// A frame may be timestamped shortly before the kernel filters it.
const filterSettle = 10 * time.Millisecond

// filterBacklogWait bounds how long a replacement waits for the reader.
const filterBacklogWait = 10 * time.Second

// waitRoom waits until the judge can remember a replacement and its undoing.
func (r *ring) waitRoom() error {
	full := func() bool {
		j := r.judge.Load()
		return j != nil && len(j.epochs) > judgeEpochs-2
	}
	for deadline := time.Now().Add(filterBacklogWait); full(); time.Sleep(5 * time.Millisecond) {
		r.fdMu.Lock()
		closed := r.fd < 0
		if !closed {
			r.settle()
		}
		r.fdMu.Unlock()
		if closed {
			return errors.New("capture closed")
		}
		if full() && time.Now().After(deadline) {
			return errors.New("too many filter changes while earlier frames are still unread")
		}
	}
	return nil
}

// SetBPF replaces the filter on every core's socket while capture runs;
// an empty expression removes it. Meanwhile every frame is held to the old or
// the new filter; see ring.setFilter. If a core fails, the ones already changed
// get their previous filter back. After very many changes in a row it waits for
// the reader to catch up, and fails without changing anything if that takes too
// long. Calls must not overlap.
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
	if err := e.setFilters(f); err != nil {
		return err
	}
	e.warnUserSpaceFilter()
	return nil
}

func (e *Engine) warnUserSpaceFilter() {
	for _, r := range e.rings {
		if !r.exact {
			slog.Warn("BPF filter is too long for the kernel, frames are filtered in user space; shorten the filter or raise net.core.optmem_max")
			return
		}
	}
}

func (e *Engine) setFilters(f bpfFilter) error {
	for i, r := range e.rings {
		if err := r.waitRoom(); err != nil {
			return fmt.Errorf("core %d: %w", i, err)
		}
	}
	old := make([]bpfFilter, len(e.rings))
	for i, r := range e.rings {
		old[i] = r.filter
		if err := r.setFilter(f); err != nil {
			errs := []error{fmt.Errorf("core %d: %w", i, err)}
			for j, r := range e.rings[:i] {
				if err := r.setFilter(old[j]); err != nil {
					errs = append(errs, fmt.Errorf("core %d: restore filter: %w", j, err))
				}
			}
			return errors.Join(errs...)
		}
	}
	return nil
}
