package capture

import (
	"errors"
	"fmt"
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

// compileBPF compiles a tcpdump expression for link; empty means no filter.
func compileBPF(link layers.LinkType, expr string) ([]unix.SockFilter, error) {
	return compileBPFForInterface("", link, expr, false)
}

// compileBPFForInterface compiles a tcpdump expression for link. On Ethernet
// links it prefers a live Linux pcap handle so libpcap emits ancillary VLAN
// instructions that match tags stripped by NIC offload as well as inline tags.
// When requireLiveVLAN is true, falling back to an offline handle is rejected
// if the compiled filter checks inline VLAN EtherTypes.
func compileBPFForInterface(iface string, link layers.LinkType, expr string, requireLiveVLAN bool) ([]unix.SockFilter, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, nil
	}
	var (
		ins     []pcap.BPFInstruction
		liveErr error
		err     error
	)
	if link == layers.LinkTypeEthernet {
		ins, liveErr, err = compileLiveBPF(iface, link, expr)
		if err != nil {
			return nil, fmt.Errorf("BPF %q: %w", expr, err)
		}
	}
	if ins == nil {
		ins, err = pcap.CompileBPFFilter(link, bpfSnapLen, expr)
		if err != nil {
			return nil, fmt.Errorf("BPF %q: %w", expr, err)
		}
		if requireLiveVLAN && link == layers.LinkTypeEthernet && hasInlineVLANCheck(ins) {
			return nil, fmt.Errorf("BPF %q: live pcap handle required for VLAN filter: %w", expr, liveErr)
		}
	}
	if len(ins) > unix.BPF_MAXINSNS {
		return nil, fmt.Errorf("BPF filter has %d instructions, the kernel accepts %d", len(ins), unix.BPF_MAXINSNS)
	}
	out := make([]unix.SockFilter, len(ins))
	for i, in := range ins {
		out[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return out, nil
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
		ins, openErr, compileErr := compileLiveBPFOn(dev, link, expr)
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

// hasInlineVLANCheck reports whether an offline-compiled Ethernet filter tests
// the 802.1Q/802.1ad/QinQ EtherTypes that libpcap emits for vlan terms.
func hasInlineVLANCheck(ins []pcap.BPFInstruction) bool {
	var q8100, q88a8, q9100 bool
	for _, in := range ins {
		if in.Code != unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K {
			continue
		}
		switch in.K {
		case 0x8100:
			q8100 = true
		case 0x88a8:
			q88a8 = true
		case 0x9100:
			q9100 = true
		}
	}
	return q8100 && q88a8 && q9100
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
	f, err := compileBPFForInterface(e.iface, e.rings[0].link, expr, e.iface != "")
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
