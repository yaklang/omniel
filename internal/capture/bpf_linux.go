package capture

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/pcap"
	"golang.org/x/sys/unix"
)

// bpfSnapLen is the accept length compiled into filters; above any frame
// the ring can deliver, so filters never truncate.
const bpfSnapLen = 262144

// dropAll is a filter that accepts nothing.
var dropAll = []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}

// compileLiveBPFOnFn is overridden in tests to simulate live handle errors.
var compileLiveBPFOnFn = compileLiveBPFOn

// compileBPF compiles a tcpdump expression for link; empty means no filter.
func compileBPF(link layers.LinkType, expr string) ([]unix.SockFilter, error) {
	f, _, err := compileBPFForInterface("", link, expr, false)
	return f, err
}

// compileBPFForInterface compiles a tcpdump expression for link. Expressions
// are always compiled offline first so syntax and unknown-netmask validation
// stay consistent and non-VLAN filters never open a live pcap handle. On
// Ethernet links, expressions using the "vlan" keyword are also compiled for
// frames whose tag was offloaded, through a live Linux pcap handle, and both
// programs are merged into one that handles either kind of frame.
//
// The merged program is somewhat longer. When only the offline one fits the
// kernel's limits it is returned alone with inlineOnly set, so a filter that
// used to load keeps loading: its vlan terms then see inline tags only.
func compileBPFForInterface(iface string, link layers.LinkType, expr string, requireLiveVLAN bool) (f []unix.SockFilter, inlineOnly bool, err error) {
	if strings.TrimSpace(expr) == "" {
		return nil, false, nil
	}
	ins, err := pcap.CompileBPFFilter(link, bpfSnapLen, expr)
	if err != nil {
		return nil, false, fmt.Errorf("BPF %q: %w", expr, err)
	}
	if len(ins) > unix.BPF_MAXINSNS {
		return nil, false, fmt.Errorf("BPF filter has %d instructions, the kernel accepts %d", len(ins), unix.BPF_MAXINSNS)
	}
	inline := toSockFilters(ins)
	if link != layers.LinkTypeEthernet || !usesVLANKeyword(expr) {
		return inline, false, nil
	}
	live, openErr, err := compileLiveBPF(iface, link, expr)
	if err != nil {
		return nil, false, fmt.Errorf("BPF %q: %w", expr, err)
	}
	if openErr != nil {
		if requireLiveVLAN {
			return nil, false, fmt.Errorf("BPF %q: live pcap handle required for VLAN filter: %w", expr, openErr)
		}
		return inline, false, nil
	}
	merged, err := mergeVLANFilter(toSockFilters(live), inline)
	if err != nil {
		return nil, false, fmt.Errorf("BPF %q: %w", expr, err)
	}
	if !kernelAccepts(merged) {
		return inline, true, nil
	}
	return merged, false, nil
}

// kernelAccepts tries f on a scratch socket. Besides BPF_MAXINSNS the kernel
// limits filter memory per socket (net.core.optmem_max).
func kernelAccepts(f []unix.SockFilter) bool {
	if len(f) > unix.BPF_MAXINSNS {
		return false
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return true // attaching to the ring reports what is wrong
	}
	defer unix.Close(fd)
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog) == nil
}

func warnInlineOnly() {
	slog.Warn("BPF filter is too long to also match offloaded VLAN tags, its vlan terms only see tags left in the frame; shorten the filter")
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
	_, _, err = compileBPFForInterface(iface, link, expr, false)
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
	f, inlineOnly, err := compileBPFForInterface(iface, e.rings[0].link, expr, e.iface != "")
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
	if inlineOnly {
		warnInlineOnly()
	}
	return nil
}
