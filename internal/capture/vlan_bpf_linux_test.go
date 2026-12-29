package capture

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/pcap"
	"golang.org/x/sys/unix"
)

// runBPF interprets a classic BPF program the way the kernel does, for a frame
// whose offloaded tag, if any, is tci. It reports whether the frame passes.
func runBPF(t *testing.T, prog []unix.SockFilter, pkt []byte, tagged bool, tci uint16) bool {
	t.Helper()
	var a, x uint32
	var m [16]uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		load := func(off uint32) (uint32, bool) {
			switch off {
			case skfADVlanTagPresent:
				if tagged {
					return 1, true
				}
				return 0, true
			case skfADVlanTag:
				return uint32(tci), true
			}
			size := map[uint16]uint32{unix.BPF_W: 4, unix.BPF_H: 2, unix.BPF_B: 1}[in.Code&0x18]
			if uint64(off)+uint64(size) > uint64(len(pkt)) {
				return 0, false
			}
			var v uint32
			for _, b := range pkt[off : off+size] {
				v = v<<8 | uint32(b)
			}
			return v, true
		}
		src := in.K
		if in.Code&0x08 != 0 {
			src = x
		}
		switch in.Code & 0x07 {
		case unix.BPF_LD, unix.BPF_LDX:
			var v uint32
			ok := true
			switch in.Code & 0xe0 {
			case unix.BPF_IMM:
				v = in.K
			case unix.BPF_ABS:
				v, ok = load(in.K)
			case unix.BPF_IND:
				v, ok = load(x + in.K)
			case unix.BPF_MEM:
				v = m[in.K]
			case unix.BPF_LEN:
				v = uint32(len(pkt))
			case unix.BPF_MSH:
				v, ok = load(in.K)
				v = v & 0xf * 4
			}
			if !ok {
				return false
			}
			if in.Code&0x07 == unix.BPF_LD {
				a = v
			} else {
				x = v
			}
		case unix.BPF_ST:
			m[in.K] = a
		case unix.BPF_STX:
			m[in.K] = x
		case unix.BPF_ALU:
			switch in.Code & 0xf0 {
			case unix.BPF_ADD:
				a += src
			case unix.BPF_SUB:
				a -= src
			case unix.BPF_MUL:
				a *= src
			case unix.BPF_AND:
				a &= src
			case unix.BPF_OR:
				a |= src
			case unix.BPF_LSH:
				a <<= src
			case unix.BPF_RSH:
				a >>= src
			default:
				t.Fatalf("ALU op %#x", in.Code)
			}
		case unix.BPF_JMP:
			var ok bool
			switch in.Code & 0xf0 {
			case unix.BPF_JA:
				pc += int(in.K)
				continue
			case unix.BPF_JEQ:
				ok = a == src
			case unix.BPF_JGT:
				ok = a > src
			case unix.BPF_JGE:
				ok = a >= src
			case unix.BPF_JSET:
				ok = a&src != 0
			}
			if ok {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET:
			return in.K != 0
		case unix.BPF_MISC:
			if in.Code&0xf8 == unix.BPF_TXA {
				a = x
			} else {
				x = a
			}
		}
	}
	t.Fatal("ran off the end of the program")
	return false
}

func kernelAccepts(f []unix.SockFilter) bool {
	fd, err := scratchSocket()
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return attachFilter(fd, f) == nil
}

// needLive skips tests that need libpcap's live code generation.
func needLive(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for a live pcap handle")
	}
	if lo, err := net.InterfaceByName("lo"); err == nil && lo.Flags&net.FlagUp != 0 {
		return "lo"
	}
	_, rx := newTestVeth(t)
	return rx
}

func maskedProgram(t *testing.T, prog []unix.SockFilter) []unix.SockFilter {
	t.Helper()
	p, err := parseBPF(prog)
	if err != nil {
		t.Fatal(err)
	}
	return assembleBPF(p)
}

// The merged program must decide exactly like the program it stands in for:
// the offloaded one when the tag is in metadata, the inline one otherwise.
func TestMergeVLANFilterEquivalent(t *testing.T) {
	dev := needLive(t)
	var pairs, ports []string
	for i := 0; i < 90; i++ {
		pairs = append(pairs, fmt.Sprintf("(src host 10.0.0.%d and dst host 10.0.1.%d)", i%8, i%5))
		ports = append(ports, fmt.Sprintf("(src host 10.0.0.%d and udp dst port %d)", i%8, 50+i%6))
	}
	hosts := longHostExpr(600)
	const link = layers.LinkTypeEthernet
	rng := rand.New(rand.NewSource(1))
	pick := func(v ...uint16) uint16 { return v[rng.Intn(len(v))] }
	frame := func() []byte {
		b := make([]byte, 12, 80)
		b[5], b[11] = byte(rng.Intn(3)), byte(rng.Intn(3))
		for n := pick(0, 0, 1, 1, 2); n > 0; n-- {
			b = binary.BigEndian.AppendUint16(b, 0x8100)
			b = binary.BigEndian.AppendUint16(b, uint16(rng.Intn(16))<<12|pick(10, 20, 30))
		}
		b = binary.BigEndian.AppendUint16(b, pick(0x0800, 0x0800, 0x0800, 0x0800, 0x0806, 0x86dd))
		ihl := pick(5, 5, 6)
		ip := make([]byte, int(ihl)*4)
		ip[0], ip[9] = 0x40|byte(ihl), byte(pick(17, 17, 6))
		if rng.Intn(8) == 0 {
			ip[7] = 1 // fragment
		}
		copy(ip[12:], []byte{10, 0, byte(rng.Intn(2)), byte(rng.Intn(9))})
		copy(ip[16:], []byte{10, 0, byte(rng.Intn(2)), byte(rng.Intn(9))})
		b = append(b, ip...)
		b = binary.BigEndian.AppendUint16(b, uint16(50+rng.Intn(6)))
		b = binary.BigEndian.AppendUint16(b, uint16(50+rng.Intn(6)))
		b = append(b, make([]byte, 16)...)
		b[len(b)-7] = byte(rng.Intn(256))
		if rng.Intn(10) == 0 {
			b = b[:14+rng.Intn(len(b)-14)] // truncated
		}
		return b
	}
	for _, tc := range []struct {
		expr string
		long bool // must stay near the size of the offline program
	}{
		{"vlan", true},
		{"not vlan", true},
		{"vlan 10", true},
		{"not vlan 10", true},
		{"vlan 10 and vlan 20 and udp port 53", true},
		{"vlan 10 or vlan 20", true},
		{"vlan 10 and udp port 53", true},
		{"udp port 53 and not vlan 10", true},
		{"udp port 53 or (vlan 10 and udp port 52)", true},
		{"vlan 10 and tcp[tcpflags] & tcp-syn != 0", true},
		{"vlan 10 and ether dst 00:00:00:00:00:01 and ip host 10.0.0.1", true},
		{"ether proto 0x0806 or ether proto 0x86dd or vlan 10", true},
		{"ip[2:2] + ip[4:2] < 9 or vlan 10 and ip[ip[0] & 1 : 1] > 3", true},
		{"vlan 10 and " + hosts, true},
		{"not vlan 10 and " + hosts, true},
		{hosts + " and not vlan 10", true},
		{hosts + " or (vlan 10 and udp port 53)", true},
		{"(vlan 10 and udp port 53) or " + hosts, true},
		{"udp port 53 or (vlan 10 and " + hosts + ")", true},
		{"vlan 10 and (" + strings.Join(pairs, " or ") + ")", false},
		{strings.Join(pairs, " or ") + " or (vlan 10 and (" + strings.Join(pairs, " or ") + "))", false},
		{"vlan 10 and (" + strings.Join(ports, " or ") + ")", false},
		{strings.Join(ports, " or ") + " or vlan 20 and udp port 53", false},
	} {
		name := tc.expr
		if len(name) > 60 {
			name = name[:30] + "..." + name[len(name)-30:]
		}
		t.Run(name, func(t *testing.T) {
			ins, err := pcap.CompileBPFFilter(link, bpfSnapLen, tc.expr)
			if err != nil {
				t.Fatal(err)
			}
			inline := toSockFilters(ins)
			live, openErr, err := compileLiveBPF(dev, link, tc.expr)
			if err != nil || openErr != nil {
				t.Fatal(err, openErr)
			}
			offloaded := maskedProgram(t, toSockFilters(live))
			merged, err := mergeVLANFilter(toSockFilters(live), inline)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("inline %d, offloaded %d, merged %d instructions", len(inline), len(offloaded), len(merged))
			if tc.long && len(merged) > len(inline)+64 {
				t.Errorf("merged program has %d instructions, the offline one %d", len(merged), len(inline))
			}
			if !kernelAccepts(merged) {
				t.Errorf("kernel rejects the merged program")
			}
			step := acceptOffloaded(inline)
			var passed int
			for i := 0; i < 20000; i++ {
				pkt, tagged := frame(), rng.Intn(2) == 0
				tci := uint16(rng.Intn(16))<<12 | pick(10, 20, 30)
				ref := inline
				if tagged {
					ref = offloaded
				}
				want := runBPF(t, ref, pkt, tagged, tci)
				if got := runBPF(t, merged, pkt, tagged, tci); got != want {
					t.Fatalf("tagged %v tci %#x frame %x: merged %v, want %v", tagged, tci, pkt, got, want)
				}
				if got := runBPF(t, step, pkt, tagged, tci); got != (want || tagged) {
					t.Fatalf("tagged %v tci %#x frame %x: step %v, merged %v", tagged, tci, pkt, got, want)
				}
				if want {
					passed++
				}
			}
			if passed == 0 || passed == 20000 {
				t.Errorf("%d of 20000 frames passed, the comparison proves nothing", passed)
			}
		})
	}
}

// Without free scratch memory nothing can be shared, but the result still
// picks the right program.
func TestMergeVLANFilterNoScratch(t *testing.T) {
	prog := func(k uint32) (p []unix.SockFilter) {
		for s := uint32(0); s < 16; s++ {
			p = append(p, unix.SockFilter{Code: unix.BPF_ST, K: s})
		}
		return append(p,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: k},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1, Jf: 1},
			unix.SockFilter{Code: unix.BPF_RET, K: bpfSnapLen},
			unix.SockFilter{Code: unix.BPF_RET})
	}
	merged, err := mergeVLANFilter(prog(0), prog(4))
	if err != nil {
		t.Fatal(err)
	}
	if !kernelAccepts(merged) {
		t.Fatal("kernel rejects the merged program")
	}
	for _, tagged := range []bool{false, true} {
		for _, pkt := range [][]byte{{1, 0, 0, 0, 0}, {0, 0, 0, 0, 1}} {
			if got := runBPF(t, merged, pkt, tagged, 0); got != (tagged == (pkt[0] == 1)) {
				t.Errorf("tagged %v frame %v: %v", tagged, pkt, got)
			}
		}
	}
}

// Conditional jumps hold 8-bit distances; farther ones go through a JA.
func TestAssembleBPFLongBranches(t *testing.T) {
	for _, pad := range []int{250, 253, 254, 255, 256, 600} {
		p := []bpfNode{
			{ins: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS}, next: 1},
			{ins: unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1}, next: pad + 2, other: pad + 3},
		}
		for i := 0; i < pad; i++ {
			p = append(p, bpfNode{ins: unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_OR | unix.BPF_K}, next: len(p) + 1})
		}
		p = append(p, bpfNode{ins: unix.SockFilter{Code: unix.BPF_RET, K: 1}}, bpfNode{ins: unix.SockFilter{Code: unix.BPF_RET}})
		prog := assembleBPF(p)
		if !runBPF(t, prog, []byte{1}, false, 0) || runBPF(t, prog, []byte{0}, false, 0) {
			t.Errorf("pad %d: wrong branch taken", pad)
		}
	}
}

// A filter that loads offline but is too long once merged keeps loading, with
// its vlan terms limited to inline tags; one too long by itself is refused.
func TestVLANFilterFallsBackToInline(t *testing.T) {
	dev := needLive(t)
	const link = layers.LinkTypeEthernet
	var terms []string
	for i := 0; i < 320; i++ {
		terms = append(terms, fmt.Sprintf("(src host 10.0.%d.%d and udp dst port %d)", i%7, i%250, 1000+i))
	}
	expr := "vlan 10 and (" + strings.Join(terms, " or ") + ")"
	want, err := pcap.CompileBPFFilter(link, bpfSnapLen, expr)
	if err != nil {
		t.Fatal(err)
	}
	f, err := compileBPFForInterface(dev, link, expr, true)
	if err != nil {
		t.Fatal(err)
	}
	if !f.inlineOnly || len(f.prog) != len(want) {
		t.Fatalf("inlineOnly %v with %d instructions, want the offline program of %d", f.inlineOnly, len(f.prog), len(want))
	}
	if err := CheckBPF(dev, expr); err != nil {
		t.Fatal(err)
	}
	if f, err := compileBPFForInterface(dev, link, "vlan 10", true); err != nil || f.inlineOnly || len(f.prog) == 0 {
		t.Fatalf("vlan 10: %d instructions, inlineOnly %v, %v", len(f.prog), f.inlineOnly, err)
	}
}

// Merging is quadratic in the program length; the longest must stay quick.
func TestMergeVLANFilterLongestIsQuick(t *testing.T) {
	prog := func(seed int64) []unix.SockFilter {
		rng := rand.New(rand.NewSource(seed))
		p := make([]unix.SockFilter, unix.BPF_MAXINSNS)
		for i := range p {
			p[i] = unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: uint32(rng.Intn(60))}
		}
		p[len(p)-1] = unix.SockFilter{Code: unix.BPF_RET, K: 1}
		return p
	}
	start := time.Now()
	if _, err := mergeVLANFilter(prog(1), prog(2)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	} else {
		t.Log(d)
	}
}

// vlanPairs is a filter whose merged program is clearly larger than the
// offline one, unlike that of a long address list.
func vlanPairs(vid, n int) string {
	var terms []string
	for i := 0; i < n; i++ {
		terms = append(terms, fmt.Sprintf("(src host 10.0.%d.%d and udp dst port %d)", i%7, i+1, 1000+i))
	}
	return fmt.Sprintf("vlan %d and (%s)", vid, strings.Join(terms, " or "))
}

// The kernel counts the old filter's memory until the new one is attached.
// Merged programs must not make a start or a replacement fail that works with
// the offline ones, and a failure on a later core restores the earlier ones.
func TestVLANFilterReplaceWithinSocketMemory(t *testing.T) {
	dev := needLive(t)
	const link = layers.LinkTypeEthernet
	exprs := []string{
		"", "udp port 53", "vlan 10", longVLANHostExpr(20), longVLANHostExpr(300), longVLANHostExpr(600),
		longHostExpr(600) + " or (vlan 10 and udp port 53)", vlanPairs(10, 28) + " and not ether host 00:11:22:33:44:55",
	}
	for _, n := range []int{5, 10, 15, 17, 18, 20, 24, 27, 28} {
		exprs = append(exprs, vlanPairs(10, n))
	}
	newRing := func() *ring {
		fd, err := scratchSocket()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		r := &ring{fd: fd, link: link}
		if err := r.setFilter(dropAll); err != nil {
			t.Fatal(err)
		}
		return r
	}
	offline, filters := make([]bpfFilter, len(exprs)), make([]bpfFilter, len(exprs))
	var merged, stepped, inlineOnly, replaced int
	for i, expr := range exprs {
		if expr == "" {
			continue
		}
		f, err := compileBPFForInterface(dev, link, expr, true)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case f.inlineOnly:
			inlineOnly++
		case f.step != nil:
			stepped++
		case usesVLANKeyword(expr):
			merged++
		}
		filters[i] = f
		ins, err := pcap.CompileBPFFilter(link, bpfSnapLen, expr)
		if err != nil {
			t.Fatal(err)
		}
		offline[i].prog = toSockFilters(ins)
	}
	for i, from := range filters {
		base := newRing()
		if err := base.setFilter(offline[i]); err != nil {
			continue // did not start before either
		}
		if err := newRing().setFilter(from); err != nil {
			t.Errorf("start with filter %d: %v", i, err)
			continue
		}
		for j, to := range filters {
			if err := base.setFilter(offline[i]); err != nil {
				base = newRing()
				if err := base.setFilter(offline[i]); err != nil {
					t.Fatal(err)
				}
			}
			works := base.setFilter(offline[j]) == nil
			first, second := newRing(), newRing()
			e := &Engine{rings: []*ring{first, second}}
			for _, r := range e.rings {
				if err := r.setFilter(from); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.setFilters(to); err != nil {
				if works {
					t.Errorf("replace filter %d with %d: %v", i, j, err)
				}
				if !slices.Equal(first.filter.prog, from.prog) {
					t.Errorf("filter %d is gone after failing to set %d", i, j)
				}
				continue
			}
			replaced++
			// Undo on the first ring when the second one fails.
			first, second = newRing(), &ring{fd: -1, link: link}
			if err := first.setFilter(from); err != nil {
				t.Fatal(err)
			}
			e.rings = []*ring{first, second}
			err := e.setFilters(to)
			if err == nil || strings.Contains(err.Error(), "restore") || !slices.Equal(first.filter.prog, from.prog) {
				t.Errorf("filter %d not restored after failing to set %d on every core: %v", i, j, err)
			}
		}
	}
	t.Logf("%d merged, %d merged with a step, %d inline only; %d replacements", merged, stepped, inlineOnly, replaced)
	if stepped == 0 {
		t.Error("no filter needed a step")
	}
}
