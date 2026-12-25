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
// Filters see frames after the NIC has stripped offloaded VLAN tags.
func compileBPF(link layers.LinkType, expr string) ([]unix.SockFilter, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, nil
	}
	ins, err := pcap.CompileBPFFilter(link, bpfSnapLen, expr)
	if err != nil {
		return nil, fmt.Errorf("BPF %q: %w", expr, err)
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

// CheckBPF reports whether expr compiles for iface. An interface whose link
// type is unknown counts as Ethernet; Open reports what is wrong with it.
func CheckBPF(iface, expr string) error {
	link, err := interfaceLink(iface)
	if err != nil {
		link = layers.LinkTypeEthernet
	}
	_, err = compileBPF(link, expr)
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
	f, err := compileBPF(e.rings[0].link, expr)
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
