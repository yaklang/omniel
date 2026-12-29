package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/pcap"
	"golang.org/x/sys/unix"
)

func TestCompileBPF(t *testing.T) {
	if f, err := compileBPF(layers.LinkTypeEthernet, " "); f != nil || err != nil {
		t.Fatalf("empty filter = %v, %v", f, err)
	}
	if f, err := compileBPF(layers.LinkTypeEthernet, "udp port 53"); len(f) == 0 || err != nil {
		t.Fatalf("udp port 53 = %v, %v", f, err)
	}
	if _, err := compileBPF(layers.LinkTypeEthernet, "udp portt 53"); err == nil {
		t.Fatal("bad expression compiled")
	}
	terms := make([]string, 2100)
	for i := range terms {
		terms[i] = fmt.Sprintf("ether[%d] = 1", i)
	}
	if f, err := compileBPF(layers.LinkTypeEthernet, strings.Join(terms, " or ")); err == nil {
		t.Fatalf("filter of %d instructions accepted", len(f))
	}
}

// When one core fails, the others keep the filter they had.
func TestSetBPFRestoresOnError(t *testing.T) {
	const link = layers.LinkTypeEthernet
	for _, tc := range []struct {
		start, next string
		passes      bool // whether start accepts the test datagram
	}{
		{"", "udp port 53", true},
		{"udp port 53", "", false},
	} {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fds[0])
		defer unix.Close(fds[1])
		open := &ring{fd: fds[0], link: link}
		e := &Engine{rings: []*ring{open}}
		if err := e.SetBPF(tc.start); err != nil {
			t.Fatal(err)
		}
		e.rings = append(e.rings, &ring{fd: -1, link: link})
		if err := e.SetBPF(tc.next); err == nil {
			t.Fatal("no error from the closed ring")
		}
		if _, err := unix.Write(fds[1], []byte("x")); err != nil {
			t.Fatal(err)
		}
		_, err = unix.Read(fds[0], make([]byte, 1))
		if (err == nil) != tc.passes {
			t.Errorf("%q after failing to set %q: read %v, want passes=%v", tc.start, tc.next, err, tc.passes)
		}
	}
}

// The start filter drops responses; SetBPF("") lets them through live.
func TestBPFFilterAndSwap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for veth and AF_PACKET")
	}
	tx, rx := "om9a", "om9b"
	exec.Command("ip", "link", "del", tx).Run()
	if out, err := exec.Command("ip", "link", "add", tx, "type", "veth", "peer", "name", rx).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", tx).Run() })
	for _, n := range []string{tx, rx} {
		os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/disable_ipv6", []byte("1"), 0)
		exec.Command("ip", "link", "set", n, "up").Run()
	}

	rec := newRecorder()
	e, err := Open(Config{Interface: rx, Cores: 2, FanoutID: 28609, BPF: "udp dst port 53", Options: Options{Packets: rec, Events: rec}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	send := rawSender(t, tx)
	exchange := func(id uint16) {
		send(udpFrame(t, "10.9.0.1", "10.9.0.53", 40000+id, 53, dnsQuery(t, id, false)))
		send(udpFrame(t, "10.9.0.53", "10.9.0.1", 53, 40000+id, dnsQuery(t, id, true)))
	}
	waitPackets := func(want uint64) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); total(e).Packets < want && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // nothing more should arrive
		if got := total(e).Packets; got != want {
			t.Fatalf("captured %d packets, want %d", got, want)
		}
	}
	for i := uint16(0); i < 10; i++ {
		exchange(i)
	}
	waitPackets(10)
	if err := e.SetBPF(""); err != nil {
		t.Fatal(err)
	}
	for i := uint16(10); i < 20; i++ {
		exchange(i)
	}
	waitPackets(30)
	if err := e.SetBPF("udp portt"); err == nil {
		t.Fatal("bad expression accepted")
	}
}

type frameCollector struct {
	mu     sync.Mutex
	frames [][]byte
}

func (c *frameCollector) WritePacket(_ int, _ gopacket.CaptureInfo, _ layers.LinkType, data []byte) error {
	c.mu.Lock()
	c.frames = append(c.frames, append([]byte(nil), data...))
	c.mu.Unlock()
	return nil
}

func (c *frameCollector) Close() error { return nil }

func (c *frameCollector) reset() [][]byte {
	c.mu.Lock()
	out := c.frames
	c.frames = nil
	c.mu.Unlock()
	return out
}

func (c *frameCollector) count() int {
	c.mu.Lock()
	n := len(c.frames)
	c.mu.Unlock()
	return n
}

func withVLANTCI(raw []byte, tci uint16) []byte {
	out := make([]byte, 0, len(raw)+4)
	out = append(out, raw[:12]...)
	out = append(out, 0x81, 0x00, byte(tci>>8), byte(tci))
	out = append(out, raw[12:]...)
	return out
}

func frameVLAN(raw []byte) (uint16, bool) {
	if len(raw) < 16 || binary.BigEndian.Uint16(raw[12:14]) != 0x8100 {
		return 0, false
	}
	return binary.BigEndian.Uint16(raw[14:16]) & 0x0fff, true
}

var testVethSeq atomic.Uint32

// newTestVeth creates a fresh veth pair with unique names without deleting any
// pre-existing interface, and removes it only if creation succeeded.
func newTestVeth(t *testing.T) (tx, rx string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for veth and AF_PACKET")
	}
	pid := os.Getpid() & 0xffff
	for attempt := 0; attempt < 32; attempt++ {
		seq := testVethSeq.Add(1) & 0xff
		tx = fmt.Sprintf("om%04x%02xa", pid, seq)
		rx = fmt.Sprintf("om%04x%02xb", pid, seq)
		if _, err := net.InterfaceByName(tx); err == nil {
			continue
		}
		if _, err := net.InterfaceByName(rx); err == nil {
			continue
		}
		out, err := exec.Command("ip", "link", "add", tx, "type", "veth", "peer", "name", rx).CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "File exists") {
				continue
			}
			t.Fatalf("ip link add %s/%s: %v %s", tx, rx, err, out)
		}
		t.Cleanup(func() { exec.Command("ip", "link", "del", tx).Run() })
		for _, n := range []string{tx, rx} {
			os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/disable_ipv6", []byte("1"), 0)
			if out, err := exec.Command("ip", "link", "set", n, "up").CombinedOutput(); err != nil {
				t.Fatalf("ip link set %s up: %v %s", n, err, out)
			}
		}
		return tx, rx
	}
	t.Fatal("could not allocate unique veth names")
	return "", ""
}

// VLAN filters must match both offloaded tags (RX) and inline tags (TX),
// masking PCP and DEI bits and preserving subsequent protocol offsets.
func TestBPFVLANOffload(t *testing.T) {
	tx, rx := newTestVeth(t)

	for _, side := range []struct {
		name      string
		iface     string
		offloaded bool
		fanoutID  uint16
	}{
		{name: "rx_offloaded", iface: rx, offloaded: true, fanoutID: 28610},
		{name: "tx_inline", iface: tx, offloaded: false, fanoutID: 28611},
	} {
		t.Run(side.name, func(t *testing.T) {
			col := &frameCollector{}
			e, err := Open(Config{Interface: side.iface, Cores: 1, FanoutID: side.fanoutID, BPF: "vlan 10", Options: Options{Packets: col}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- e.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()

			send := rawSender(t, tx)
			untagged53 := udpFrame(t, "10.10.0.1", "10.10.0.53", 40001, 53, []byte("a"))
			vlan10Plain53 := withVLANTCI(udpFrame(t, "10.10.0.2", "10.10.0.53", 40002, 53, []byte("b")), 10)
			vlan10PCP53 := withVLANTCI(udpFrame(t, "10.10.0.3", "10.10.0.53", 40003, 53, []byte("c")), 5<<13|10)
			vlan10DEI54 := withVLANTCI(udpFrame(t, "10.10.0.4", "10.10.0.54", 40004, 54, []byte("d")), 1<<12|10)
			vlan20PCPDEI53 := withVLANTCI(udpFrame(t, "10.10.0.5", "10.10.0.53", 40005, 53, []byte("e")), 3<<13|1<<12|20)

			sendBatch := func() {
				send(untagged53)
				send(vlan10Plain53)
				send(vlan10PCP53)
				send(vlan10DEI54)
				send(vlan20PCPDEI53)
			}
			expect := func(expr string, wantCount int, check func([][]byte)) {
				t.Helper()
				col.reset()
				sendBatch()
				for deadline := time.Now().Add(2 * time.Second); col.count() < wantCount && time.Now().Before(deadline); {
					time.Sleep(10 * time.Millisecond)
				}
				time.Sleep(50 * time.Millisecond)
				got := col.reset()
				if len(got) != wantCount {
					t.Fatalf("bpf %q: captured %d frames, want %d", expr, len(got), wantCount)
				}
				if check != nil {
					check(got)
				}
			}

			expect("vlan 10", 3, func(frames [][]byte) {
				seenTCI := map[uint16]bool{}
				for i, f := range frames {
					vid, ok := frameVLAN(f)
					if !ok || vid != 10 {
						t.Fatalf("vlan 10 frame %d: vlan=(%d, %v), want (10, true)", i, vid, ok)
					}
					seenTCI[binary.BigEndian.Uint16(f[14:16])] = true
				}
				for _, want := range []uint16{10, 5<<13 | 10, 1<<12 | 10} {
					if !seenTCI[want] {
						t.Fatalf("vlan 10 missing TCI 0x%04x, got %v", want, seenTCI)
					}
				}
			})

			if err := e.SetBPF("not vlan 10"); err != nil {
				t.Fatal(err)
			}
			expect("not vlan 10", 2, func(frames [][]byte) {
				var sawUntagged, saw20 bool
				for _, f := range frames {
					vid, ok := frameVLAN(f)
					switch {
					case !ok:
						sawUntagged = true
					case vid == 20:
						saw20 = true
					default:
						t.Fatalf("not vlan 10 accepted unexpected VLAN %d", vid)
					}
				}
				if !sawUntagged || !saw20 {
					t.Fatalf("not vlan 10: sawUntagged=%v saw20=%v", sawUntagged, saw20)
				}
			})

			if err := e.SetBPF("vlan 10 and udp port 53"); err != nil {
				t.Fatal(err)
			}
			expect("vlan 10 and udp port 53", 2, func(frames [][]byte) {
				for i, f := range frames {
					vid, ok := frameVLAN(f)
					if !ok || vid != 10 {
						t.Fatalf("vlan 10 and udp port 53 frame %d: vlan=(%d, %v), want (10, true)", i, vid, ok)
					}
				}
			})

			if err := e.SetBPF("not vlan"); err != nil {
				t.Fatal(err)
			}
			expect("not vlan", 1, func(frames [][]byte) {
				if vid, ok := frameVLAN(frames[0]); ok {
					t.Fatalf("not vlan accepted VLAN %d", vid)
				}
			})

			if err := e.SetBPF("vlan"); err != nil {
				t.Fatal(err)
			}
			expect("vlan", 4, func(frames [][]byte) {
				for i, f := range frames {
					if _, ok := frameVLAN(f); !ok {
						t.Fatalf("vlan frame %d was untagged", i)
					}
				}
			})

			if err := e.SetBPF("udp port 53 and not vlan 10"); err != nil {
				t.Fatal(err)
			}
			if side.offloaded {
				expect("udp port 53 and not vlan 10", 2, func(frames [][]byte) {
					var sawUntagged, saw20 bool
					for _, f := range frames {
						vid, ok := frameVLAN(f)
						switch {
						case !ok:
							sawUntagged = true
						case vid == 20:
							saw20 = true
						default:
							t.Fatalf("udp port 53 and not vlan 10 accepted unexpected VLAN %d", vid)
						}
					}
					if !sawUntagged || !saw20 {
						t.Fatalf("udp port 53 and not vlan 10: sawUntagged=%v saw20=%v", sawUntagged, saw20)
					}
				})
			} else {
				// For inline frames, `udp port 53` before `vlan` checks EtherType at
				// offset 12, matching only untagged UDP 53 frames (standard libpcap).
				expect("udp port 53 and not vlan 10", 1, func(frames [][]byte) {
					if vid, ok := frameVLAN(frames[0]); ok {
						t.Fatalf("udp port 53 and not vlan 10 accepted unexpected inline VLAN %d", vid)
					}
				})
			}
		})
	}
}

func TestCompileBPFRejectsIPBroadcast(t *testing.T) {
	for _, expr := range []string{"ip broadcast", "vlan 10 and ip broadcast"} {
		if _, err := compileBPF(layers.LinkTypeEthernet, expr); err == nil {
			t.Errorf("compileBPF(%q) = nil, want netmask error", expr)
		}
		if err := CheckBPF("lo", expr); err == nil {
			t.Errorf("CheckBPF(lo, %q) = nil, want netmask error", expr)
		}
		if _, err := compileBPFForInterface("lo", layers.LinkTypeEthernet, expr, true); err == nil {
			t.Errorf("compileBPFForInterface(lo, %q, true) = nil, want netmask error", expr)
		}
	}
}

func TestSetBPFNonVLANPortsWhenInterfaceRenamed(t *testing.T) {
	tx, rx := newTestVeth(t)
	e, err := Open(Config{Interface: rx, Cores: 1, FanoutID: 28612, BPF: "udp port 53", Options: Options{}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()

	// Rename rx so the original interface name no longer exists; when lo is
	// also down, SetBPF must still accept non-VLAN port expressions whose
	// port numbers match VLAN EtherTypes (0x8100, 0x88a8, 0x9100).
	renamed := rx + "r"
	if out, err := exec.Command("ip", "link", "set", rx, "down").CombinedOutput(); err != nil {
		t.Fatalf("down %s: %v %s", rx, err, out)
	}
	if out, err := exec.Command("ip", "link", "set", rx, "name", renamed).CombinedOutput(); err != nil {
		t.Fatalf("rename %s: %v %s", rx, err, out)
	}
	if out, err := exec.Command("ip", "link", "set", renamed, "up").CombinedOutput(); err != nil {
		t.Fatalf("up %s: %v %s", renamed, err, out)
	}
	_ = tx

	const expr = "udp port 33024 or udp port 34984 or udp port 37120"
	if err := CheckBPF(rx, expr); err != nil {
		t.Fatalf("CheckBPF(%q): %v", expr, err)
	}
	if err := e.SetBPF(expr); err != nil {
		t.Fatalf("SetBPF(%q): %v", expr, err)
	}
	if err := e.SetBPF("vlan 10"); err != nil {
		t.Fatalf("SetBPF(\"vlan 10\") after rename: %v", err)
	}
}

func TestUsesVLANKeyword(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want bool
	}{
		{"vlan", true},
		{"vlan 10", true},
		{"not vlan 10", true},
		{"!vlan 10", true},
		{"not(vlan 10)", true},
		{"(vlan)", true},
		{"vlan 10 and udp port 53", true},
		{"udp port 53 and not vlan 10", true},
		{"udp port 53", false},
		{"udp port 33024 or udp port 34984 or udp port 37120", false},
		{"ether proto 0x8100", false},
		{"host vlan.example.com", false},
		{"host my-vlan", false},
		{"host vlan10", false},
		{"host vlan_1", false},
	} {
		if got := usesVLANKeyword(tc.expr); got != tc.want {
			t.Errorf("usesVLANKeyword(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

func TestCompileBPFRequiresLiveHandleOnlyForVLAN(t *testing.T) {
	orig := compileLiveBPFOnFn
	var liveCalls int
	compileLiveBPFOnFn = func(dev string, link layers.LinkType, expr string) ([]pcap.BPFInstruction, error, error) {
		liveCalls++
		return nil, errors.New("simulated open failure"), nil
	}
	t.Cleanup(func() { compileLiveBPFOnFn = orig })

	for _, expr := range []string{"udp port 53", "udp port 33024 or udp port 34984 or udp port 37120"} {
		liveCalls = 0
		if _, err := compileBPFForInterface("any0", layers.LinkTypeEthernet, expr, true); err != nil {
			t.Fatalf("non-VLAN filter %q failed when live handle fails: %v", expr, err)
		}
		if liveCalls != 0 {
			t.Fatalf("non-VLAN filter %q invoked live handle %d times, want 0", expr, liveCalls)
		}
	}

	for _, expr := range []string{"vlan 10", "udp port 53 and not vlan 10"} {
		liveCalls = 0
		if _, err := compileBPFForInterface("any0", layers.LinkTypeEthernet, expr, true); err == nil {
			t.Fatalf("VLAN filter %q compiled with requireLiveVLAN=true despite simulated open failure", expr)
		}
		if liveCalls == 0 {
			t.Fatalf("VLAN filter %q did not try live handle", expr)
		}
		if _, err := compileBPFForInterface("any0", layers.LinkTypeEthernet, expr, false); err != nil {
			t.Fatalf("VLAN filter %q failed with requireLiveVLAN=false: %v", expr, err)
		}
	}
}

func TestMaskAncillaryVID(t *testing.T) {
	// Program without masking (libpcap 1.8.1 output for `vlan 10`).
	unmasked := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTagPresent},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 3, K: 1},
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTag},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: 10},
		{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	got, err := maskAncillaryVID(unmasked)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(unmasked)+1 {
		t.Fatalf("len = %d, want %d", len(got), len(unmasked)+1)
	}
	if got[1].Jf != 4 {
		t.Fatalf("vlanp jump jf = %d, want 4", got[1].Jf)
	}
	if !isVIDMask(got[3]) {
		t.Fatalf("got[3] = %+v, want and #0x0fff", got[3])
	}
	if got[4].Code != unmasked[3].Code || got[4].K != 10 || got[4].Jt != 0 || got[4].Jf != 1 {
		t.Fatalf("got[4] = %+v, want jeq #10 jt=0 jf=1", got[4])
	}

	// Idempotent when already masked (directly or via unconditional jump).
	again, err := maskAncillaryVID(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != len(got) {
		t.Fatalf("second pass changed len from %d to %d", len(got), len(again))
	}

	viaJA := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTag},
		{Code: unix.BPF_JMP | unix.BPF_JA, K: 1},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 14},
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: vlanVIDMask},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: 10},
		{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	unchanged, err := maskAncillaryVID(viaJA)
	if err != nil {
		t.Fatal(err)
	}
	if len(unchanged) != len(viaJA) {
		t.Fatalf("viaJA len = %d, want %d", len(unchanged), len(viaJA))
	}

	// Branch relaxation: a jf=255 conditional jump crosses 255 after inserting
	// `and #0x0fff` and must be relaxed with a JA trampoline instead of wrapping.
	longProg := make([]unix.SockFilter, 0, 260)
	longProg = append(longProg,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTagPresent},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 255, K: 1},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTag},
	)
	for i := 0; i < 253; i++ {
		longProg = append(longProg, unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_OR | unix.BPF_K, K: 0})
	}
	longProg = append(longProg,
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	)
	relaxed, err := maskAncillaryVID(longProg)
	if err != nil {
		t.Fatal(err)
	}
	// Original jf=255 pointed to ret #0 (last instruction); after inserting
	// `and #0x0fff` and relaxing the branch with a JA trampoline, the false
	// path must jump via relaxed[2] to the final ret #0 instruction.
	if relaxed[1].Jt != 1 || relaxed[1].Jf != 0 {
		t.Fatalf("relaxed[1] = %+v, want jt=1 jf=0", relaxed[1])
	}
	if relaxed[2].Code != unix.BPF_JMP|unix.BPF_JA || 2+1+int(relaxed[2].K) != len(relaxed)-1 {
		t.Fatalf("relaxed[2] = %+v, want JA to last instruction %d", relaxed[2], len(relaxed)-1)
	}
	// Verify the kernel accepts the relaxed program on a real socket.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	prog := unix.SockFprog{Len: uint16(len(relaxed)), Filter: &relaxed[0]}
	if err := unix.SetsockoptSockFprog(fds[0], unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		t.Fatalf("kernel rejected relaxed BPF program: %v", err)
	}
}

func longVLANHostExpr(n int) string {
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		addrs[i] = fmt.Sprintf("10.%d.%d.%d", i%17, i/127, 1+i%127)
	}
	return "vlan 10 and (ip host " + strings.Join(addrs, " or ") + ")"
}

// Long VLAN filters that fit within BPF_MAXINSNS offline must still validate,
// open, and hot-reload on both offloaded (RX) and inline (TX) paths, while
// filters exceeding BPF_MAXINSNS remain rejected.
func TestBPFLongVLANFilter(t *testing.T) {
	tx, rx := newTestVeth(t)
	expr := longVLANHostExpr(600)

	if err := CheckBPF(rx, expr); err != nil {
		t.Fatalf("CheckBPF(600 hosts): %v", err)
	}
	if _, err := compileBPFForInterface(rx, layers.LinkTypeEthernet, longVLANHostExpr(1500), true); err == nil {
		t.Fatal("over-limit VLAN filter accepted")
	}

	firstHost := "10.0.0.1"
	lastHost := fmt.Sprintf("10.%d.%d.%d", 599%17, 599/127, 1+599%127)
	send := rawSender(t, tx)
	untaggedMatch := udpFrame(t, firstHost, "10.250.0.1", 40001, 53, []byte("u"))
	vlan10First := withVLANTCI(udpFrame(t, firstHost, "10.250.0.1", 40002, 53, []byte("a")), 10)
	vlan10LastPCPDEI := withVLANTCI(udpFrame(t, "10.250.0.1", lastHost, 40003, 54, []byte("b")), 5<<13|1<<12|10)
	vlan10Miss := withVLANTCI(udpFrame(t, "10.250.0.2", "10.250.0.3", 40004, 53, []byte("c")), 10)
	vlan20Match := withVLANTCI(udpFrame(t, firstHost, "10.250.0.1", 40005, 53, []byte("d")), 20)

	verifyBatch := func(t *testing.T, col *frameCollector) {
		t.Helper()
		col.reset()
		send(untaggedMatch)
		send(vlan10First)
		send(vlan10LastPCPDEI)
		send(vlan10Miss)
		send(vlan20Match)
		for deadline := time.Now().Add(2 * time.Second); col.count() < 2 && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		got := col.reset()
		if len(got) != 2 {
			t.Fatalf("captured %d frames, want 2", len(got))
		}
		seenTCI := map[uint16]bool{}
		for i, f := range got {
			vid, ok := frameVLAN(f)
			if !ok || vid != 10 {
				t.Fatalf("frame %d: vlan=(%d, %v), want (10, true)", i, vid, ok)
			}
			seenTCI[binary.BigEndian.Uint16(f[14:16])] = true
		}
		for _, want := range []uint16{10, 5<<13 | 1<<12 | 10} {
			if !seenTCI[want] {
				t.Fatalf("missing TCI 0x%04x, got %v", want, seenTCI)
			}
		}
	}

	for _, side := range []struct {
		name     string
		iface    string
		fanoutID uint16
	}{
		{name: "rx_offloaded", iface: rx, fanoutID: 28613},
		{name: "tx_inline", iface: tx, fanoutID: 28614},
	} {
		t.Run(side.name+"/open", func(t *testing.T) {
			col := &frameCollector{}
			e, err := Open(Config{Interface: side.iface, Cores: 1, FanoutID: side.fanoutID, BPF: expr, Options: Options{Packets: col}})
			if err != nil {
				t.Fatalf("Open with 600-host VLAN filter: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- e.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			verifyBatch(t, col)
		})

		t.Run(side.name+"/reload", func(t *testing.T) {
			col := &frameCollector{}
			e, err := Open(Config{Interface: side.iface, Cores: 1, FanoutID: side.fanoutID + 2, BPF: "udp port 53", Options: Options{Packets: col}})
			if err != nil {
				t.Fatalf("Open with udp filter: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- e.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			if err := e.SetBPF(expr); err != nil {
				t.Fatalf("SetBPF to 600-host VLAN filter: %v", err)
			}
			verifyBatch(t, col)
		})
	}
}

func TestMergeVLANFilter(t *testing.T) {
	attachCheck := func(t *testing.T, prog []unix.SockFilter) {
		t.Helper()
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fds[0])
		defer unix.Close(fds[1])
		fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
		if err := unix.SetsockoptSockFprog(fds[0], unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
			t.Fatalf("kernel rejected merged BPF (%d insns): %v", len(prog), err)
		}
	}

	// Synthetic suffix with live X across shifted ABS and live A across shifted MSH.
	offProg := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTagPresent},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 10, K: 1},
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: skfADVlanTag},
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: vlanVIDMask},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 7, K: 10},
		// Shared suffix starts at index 5:
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},   // unshifted (MAC)
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 14}, // shifted MSH with A live across it
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 4, K: 1},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12}, // shifted ABS with X live across it
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 14}, // shifted IND using preserved X
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: 53},
		{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	inlProg := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 10, K: 0x8100},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 14},
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: vlanVIDMask},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 7, K: 10},
		// Shared suffix starts at index 5 (matches offProg[5:] with +4 on shifted loads):
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 18},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 4, K: 1},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 16},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 18},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: 53},
		{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	merged, err := mergeVLANSuffix(offProg, inlProg)
	if err != nil {
		t.Fatalf("mergeVLANSuffix: %v", err)
	}
	if merged == nil {
		t.Fatal("mergeVLANSuffix returned nil")
	}
	attachCheck(t, merged)

	// When all 16 scratch slots are used, mergeVLANFilter falls back cleanly.
	var busyOff, busyInl []unix.SockFilter
	for s := uint32(0); s < 16; s++ {
		busyOff = append(busyOff, unix.SockFilter{Code: unix.BPF_ST, K: s})
		busyInl = append(busyInl, unix.SockFilter{Code: unix.BPF_ST, K: s})
	}
	busyOff = append(busyOff,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
	)
	busyInl = append(busyInl,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 16},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: bpfSnapLen},
	)
	fallback, err := mergeVLANFilter(busyOff, busyInl)
	if err != nil {
		t.Fatalf("mergeVLANFilter fallback: %v", err)
	}
	if len(fallback) != 3+len(busyOff)+len(busyInl) {
		t.Fatalf("fallback len = %d, want %d", len(fallback), 3+len(busyOff)+len(busyInl))
	}
	attachCheck(t, fallback)

	// Verify live-compiled long VLAN expressions stay close to offline size and
	// attach cleanly on real Linux sockets.
	if os.Geteuid() != 0 {
		return
	}
	_, rx := newTestVeth(t)
	addrs := make([]string, 600)
	for i := range addrs {
		addrs[i] = fmt.Sprintf("10.%d.%d.%d", i%17, i/127, 1+i%127)
	}
	hostList := "(ip host " + strings.Join(addrs, " or ") + ")"
	for _, tc := range []struct {
		name string
		expr string
	}{
		{"vlan_and_600_hosts", "vlan 10 and " + hostList},
		{"not_vlan_and_600_hosts", "not vlan 10 and " + hostList},
		{"600_hosts_and_not_vlan", hostList + " and not vlan 10"},
		{"vlan_and_400_hosts", longVLANHostExpr(400)},
		{"vlan_mac_and_ip", "vlan 10 and ether dst 00:11:22:33:44:55 and ip host 10.0.0.1"},
		{"vlan_tcp_syn", "vlan 10 and tcp[tcpflags] & tcp-syn != 0"},
		{"qinq_udp", "vlan 10 and vlan 20 and udp port 53"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offIns, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, bpfSnapLen, tc.expr)
			if err != nil {
				t.Fatalf("offline compile: %v", err)
			}
			prog, err := compileBPFForInterface(rx, layers.LinkTypeEthernet, tc.expr, true)
			if err != nil {
				t.Fatalf("compileBPFForInterface: %v", err)
			}
			if len(prog) > len(offIns)+64 {
				t.Fatalf("merged len = %d, offline len = %d (overhead > 64)", len(prog), len(offIns))
			}
			attachCheck(t, prog)
		})
	}
}
