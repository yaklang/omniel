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

// scratchSocket returns a socket for trying filters on.
func scratchSocket() (int, error) {
	return unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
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
			loose := acceptOffloaded(inline)
			var passed int
			for i := 0; i < 20000; i++ {
				pkt, tagged := frame(), rng.Intn(2) == 0
				tci := uint16(rng.Intn(16))<<12 | pick(10, 20, 30)
				ref := inline
				if tagged {
					ref = offloaded
				}
				want := runBPF(ref, pkt, uint32(len(pkt)), tagged, tci, 0)
				if got := runBPF(merged, pkt, uint32(len(pkt)), tagged, tci, 0); got != want {
					t.Fatalf("tagged %v tci %#x frame %x: merged %v, want %v", tagged, tci, pkt, got, want)
				}
				if got := runBPF(loose, pkt, uint32(len(pkt)), tagged, tci, 0); got != (want || tagged) {
					t.Fatalf("tagged %v tci %#x frame %x: loose %v, merged %v", tagged, tci, pkt, got, want)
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
			if got := runBPF(merged, pkt, uint32(len(pkt)), tagged, 0, 0); got != (tagged == (pkt[0] == 1)) {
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
		if !runBPF(prog, []byte{1}, uint32(len([]byte{1})), false, 0, 0) || runBPF(prog, []byte{0}, uint32(len([]byte{0})), false, 0, 0) {
			t.Errorf("pad %d: wrong branch taken", pad)
		}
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
// Whatever can start or be replaced with the offline programs must work with
// the merged ones, and a failure on a later core restores the earlier ones.
func TestVLANFilterReplaceWithinSocketMemory(t *testing.T) {
	dev := needLive(t)
	const link = layers.LinkTypeEthernet
	exprs := []string{
		"", "udp port 53", "vlan 10", longVLANHostExpr(20), longVLANHostExpr(300), longVLANHostExpr(600),
		longHostExpr(600) + " or (vlan 10 and udp port 53)", vlanPairs(10, 28) + " and not ether host 00:11:22:33:44:55",
		vlanPairs(10, 37) + " and not ether broadcast", vlanPairs(10, 320),
	}
	for _, n := range []int{2, 5, 10, 15, 17, 18, 20, 24, 27, 28} {
		exprs = append(exprs, vlanPairs(10, n))
	}
	var fds []int // of the pair being tested
	closeAll := func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
		fds = nil
	}
	defer closeAll()
	newRing := func() *ring {
		fd, err := scratchSocket()
		if err != nil {
			t.Fatal(err)
		}
		fds = append(fds, fd)
		r := &ring{fd: fd, link: link}
		if err := r.setFilter(dropAll); err != nil {
			t.Fatal(err)
		}
		return r
	}
	// Without a judge the kernel has to hold the whole filter.
	check := func(r *ring, want bpfFilter) {
		t.Helper()
		if !slices.Equal(r.filter.prog, want.prog) {
			t.Error("wrong filter in effect")
		}
		j := r.judge.Load()
		if j == nil {
			if !r.exact || !slices.Equal(r.kernel, want.prog) {
				t.Error("inexact kernel filter without a judge")
			}
			return
		}
		if last := j.epochs[len(j.epochs)-1]; j.exact != r.exact || last.until != 0 || !slices.Equal(last.prog, want.prog) {
			t.Error("the judge does not apply the filter in effect")
		}
	}
	filters := make([]bpfFilter, len(exprs))
	for i, expr := range exprs {
		f, err := compileBPFForInterface(dev, link, expr, true)
		if err != nil {
			t.Fatal(err)
		}
		filters[i] = f
	}
	var direct, judged, inexact int
	for i, from := range filters {
		for j, to := range filters {
			closeAll()
			first, second := newRing(), newRing()
			e := &Engine{rings: []*ring{first, second}}
			if err := e.setFilters(from); err != nil {
				t.Fatalf("start with filter %d: %v", i, err)
			}
			check(first, from)
			if err := e.setFilters(to); err != nil {
				t.Errorf("replace filter %d with %d: %v", i, j, err)
				continue
			}
			check(first, to)
			check(second, to)
			switch {
			case !first.exact:
				inexact++
			case first.judge.Load() != nil:
				judged++
			default:
				direct++
			}
			// Undo on the first ring when the second one fails.
			first, second = newRing(), &ring{fd: -1, link: link}
			if err := first.setFilter(from); err != nil {
				t.Fatal(err)
			}
			e.rings = []*ring{first, second}
			if err := e.setFilters(to); err == nil || strings.Contains(err.Error(), "restore") {
				t.Errorf("filter %d with %d on a closed core: %v", i, j, err)
			}
			check(first, from)
		}
	}
	t.Logf("%d replaced directly, %d with a judge, %d left inexact", direct, judged, inexact)
	if direct == 0 || judged == 0 {
		t.Error("not every way of replacing was tested")
	}
}

// A filter that cannot be attached at all leaves the previous one in place.
func TestSetFilterRestoresAfterDetaching(t *testing.T) {
	fd, err := scratchSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	r := &ring{fd: fd}
	if err := r.setFilter(dropAll); err != nil {
		t.Fatal(err)
	}
	tooLong := bpfFilter{prog: make([]unix.SockFilter, unix.BPF_MAXINSNS+1)}
	if err := r.setFilter(tooLong); err == nil {
		t.Fatal("over-limit program accepted")
	}
	j := r.judge.Load()
	if j == nil || len(j.epochs) != 3 || !j.exact || j.epochs[0].until != j.epochs[1].from || !slices.Equal(j.epochs[1].prog, dropAll.prog) || !slices.Equal(j.epochs[2].prog, dropAll.prog) || !slices.Equal(r.kernel, dropAll.prog) {
		t.Fatalf("judge %+v, kernel %v", j, r.kernel)
	}
}

func TestJudge(t *testing.T) {
	ret := func(k byte) []unix.SockFilter { // accepts frames starting with k
		return []unix.SockFilter{
			{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS},
			{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(k), Jf: 1},
			{Code: unix.BPF_RET, K: 1},
			{Code: unix.BPF_RET},
		}
	}
	is := func(j *judge, ts int64, k byte, want bool) {
		t.Helper()
		if got := j.accepts(ts, []byte{k}, 1, false, 0, 0); got != want {
			t.Errorf("frame %d at %d: %v, want %v", k, ts, got, want)
		}
	}
	base := &judge{epochs: []epoch{{prog: ret(1)}}, exact: true}
	during := base.start(ret(2))
	after := during.finish(true)
	from, until := after.epochs[1].from, after.epochs[0].until
	if from == 0 || until < from {
		t.Fatalf("epochs %d to %d", from, until)
	}
	for k := byte(1); k <= 3; k++ {
		is(during, from-1, k, k == 1)
		is(during, until+1, k, k != 3)
		is(after, from-1, k, k == 1)
		is(after, from, k, k != 3)
		is(after, until, k, k != 3)
		is(after, until+1, k, k == 2)
		is(during.resume(), until+1, k, k != 3)
		is(base.resume(), until+1, k, k == 1)
	}
	// The kernel filtered exactly up to the time a new judge starts from.
	since := time.Now().Add(-time.Minute)
	fresh := newJudge(ret(1), since)
	is(fresh, since.UnixNano()-1, 3, true)
	is(fresh, since.UnixNano()+1, 3, false)
	is(fresh, since.UnixNano()+1, 1, true)
	// Unless the wall clock was set back since.
	is(newJudge(ret(1), time.Now().Add(time.Hour)), time.Now().Add(time.Minute).UnixNano(), 3, false)

	// The wall clock was set back in between, so no epoch covers ts 150.
	is(&judge{epochs: []epoch{{prog: ret(1), from: 200, until: 100}, {prog: ret(2), from: 160}}}, 150, 2, true)

	// Frames of a replaced filter may be in any block up to the last one filled
	// when the grace is over; it is dropped once the reader is past that.
	filled := uint64(7)
	settle := func(j *judge, walked uint64) (*judge, bool) {
		return j.settle(walked, func() uint64 { return filled })
	}
	if _, ok := settle(after, 9); ok {
		t.Error("settled at once")
	}
	old := func(j *judge) *judge {
		c := &judge{epochs: slices.Clone(j.epochs), exact: j.exact}
		for i := range c.epochs {
			if e := &c.epochs[i]; !e.done.IsZero() {
				e.done = e.done.Add(-judgeGrace)
			}
		}
		return c
	}
	marked, ok := settle(old(after), 6)
	if !ok || marked == nil || len(marked.epochs) != 2 {
		t.Fatalf("unread block: settled to %v, %v", marked, ok)
	}
	filled = 9 // later blocks do not matter
	if _, ok := settle(marked, 6); ok {
		t.Error("settled before the block was read")
	}
	if s, ok := settle(marked, 7); !ok || s != nil {
		t.Errorf("exact: settled to %v, %v", s, ok)
	}
	if s, ok := settle(old(base.resume()), 9); !ok || s != nil {
		t.Errorf("resumed: settled to %v, %v", s, ok)
	}
	s, ok := settle(old(during.finish(false)), 9)
	if !ok || s == nil || len(s.epochs) != 1 {
		t.Fatalf("inexact: settled to %v, %v", s, ok)
	}
	is(s, 0, 2, true)
	is(s, 0, 1, false)
	if _, ok := settle(s, 9); ok {
		t.Error("settled twice")
	}
	// A newer replacement does not hold up older ones.
	s, ok = settle(old(after).start(ret(3)).finish(true), 9)
	if !ok || s == nil || len(s.epochs) != 2 {
		t.Fatalf("two replacements: settled to %v, %v", s, ok)
	}
}

func TestRunBPFPktType(t *testing.T) {
	udp53 := udpFrame(t, "10.0.0.1", "10.0.0.2", 40001, 53, []byte("a"))
	udp80 := udpFrame(t, "10.0.0.1", "10.0.0.2", 40001, 80, []byte("a"))

	for _, tc := range []struct {
		expr    string
		frame   []byte
		pktType uint8
		want    bool
	}{
		{"inbound", udp53, unix.PACKET_HOST, true},
		{"inbound", udp53, unix.PACKET_BROADCAST, true},
		{"inbound", udp53, unix.PACKET_OUTGOING, false},
		{"outbound", udp53, unix.PACKET_HOST, false},
		{"outbound", udp53, unix.PACKET_OUTGOING, true},
		{"not outbound", udp53, unix.PACKET_HOST, true},
		{"not outbound", udp53, unix.PACKET_OUTGOING, false},
		{"not inbound", udp53, unix.PACKET_HOST, false},
		{"not inbound", udp53, unix.PACKET_OUTGOING, true},
		{"inbound or udp port 53", udp53, unix.PACKET_OUTGOING, true},
		{"inbound or udp port 53", udp80, unix.PACKET_OUTGOING, false},
		{"inbound or udp port 53", udp80, unix.PACKET_HOST, true},
	} {
		prog, err := compileBPF(layers.LinkTypeEthernet, tc.expr)
		if err != nil {
			t.Fatalf("compileBPF(%q): %v", tc.expr, err)
		}
		if err := checkJudgeBPF(prog); err != nil {
			t.Fatalf("checkJudgeBPF(%q): %v", tc.expr, err)
		}
		if got := runBPF(prog, tc.frame, uint32(len(tc.frame)), false, 0, tc.pktType); got != tc.want {
			t.Errorf("runBPF(%q, pktType=%d) = %v, want %v", tc.expr, tc.pktType, got, tc.want)
		}
	}
}

func TestSetFilterRejectsUnsupportedAncillary(t *testing.T) {
	fd, err := scratchSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	// An unimplemented ancillary load (SKF_AD_OFF + SKF_AD_IFINDEX = 0xfffff008).
	const skfADIfindex = skfADOff + 8
	unsupported := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: skfADIfindex},
		{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
	}
	if err := checkJudgeBPF(unsupported); err == nil {
		t.Fatal("checkJudgeBPF accepted unsupported ancillary load")
	}

	// Entering user-space evaluation on ENOMEM must fail without installing a judge.
	r := &ring{fd: fd, link: layers.LinkTypeEthernet}
	if err := r.setFilter(dropAll); err != nil {
		t.Fatal(err)
	}
	overLimit := append(slices.Clone(unsupported), make([]unix.SockFilter, unix.BPF_MAXINSNS)...)
	if err := r.setFilter(bpfFilter{prog: overLimit}); err == nil {
		t.Fatal("setFilter accepted unsupported ancillary load on ENOMEM")
	}
	if r.judge.Load() != nil {
		t.Fatal("judge was installed despite rejected ancillary load")
	}

	// Entering user-space evaluation on ENOMEM must fail if the existing filter
	// itself uses an unsupported ancillary load.
	r.filter = bpfFilter{prog: unsupported}
	validOverLimit := make([]unix.SockFilter, unix.BPF_MAXINSNS+1)
	if err := r.setFilter(bpfFilter{prog: validOverLimit}); err == nil {
		t.Fatal("setFilter accepted ENOMEM fallback when existing filter uses unsupported ancillary load")
	}
	if r.judge.Load() != nil {
		t.Fatal("judge was installed despite unsupported existing filter")
	}
	r.filter = dropAll

	// Replacing a filter while a judge is already active must reject it before modifying the judge.
	active := newJudge(dropAll.prog, time.Now())
	r.judge.Store(active)
	if err := r.setFilter(bpfFilter{prog: unsupported}); err == nil {
		t.Fatal("setFilter accepted unsupported ancillary load with active judge")
	}
	if r.judge.Load() != active {
		t.Fatal("active judge was modified despite rejected ancillary load")
	}
}
