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

func longHostExpr(n int) string {
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		addrs[i] = fmt.Sprintf("10.%d.%d.%d", i%17, i/127, 1+i%127)
	}
	return "(ip host " + strings.Join(addrs, " or ") + ")"
}

func longVLANHostExpr(n int) string { return "vlan 10 and " + longHostExpr(n) }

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

			// Address list ahead of the vlan term: it applies to frames as the
			// socket sees them, so inline-tagged ones only match the vlan term.
			// The kernel counts the old filter's memory until the new one is in,
			// so two this long cannot follow each other directly.
			if err := e.SetBPF("udp port 53"); err != nil {
				t.Fatal(err)
			}
			if err := e.SetBPF(longHostExpr(600) + " or (vlan 10 and udp port 53)"); err != nil {
				t.Fatalf("SetBPF to 600 hosts or VLAN: %v", err)
			}
			want := 3
			if side.iface == rx {
				want = 5
			}
			col.reset()
			for _, f := range [][]byte{untaggedMatch, vlan10First, vlan10LastPCPDEI, vlan10Miss, vlan20Match} {
				send(f)
			}
			for deadline := time.Now().Add(2 * time.Second); col.count() < want && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			if got := col.count(); got != want {
				t.Fatalf("600 hosts or VLAN: captured %d frames, want %d", got, want)
			}
		})
	}
}

// Combined conditions grow when merged. They must still start, replace each
// other and see offloaded tags, in the kernel or in user space.
func TestBPFVLANPairsReplace(t *testing.T) {
	tx, rx := newTestVeth(t)
	send := rawSender(t, tx)
	col := &frameCollector{}
	first := vlanPairs(10, 28) + " and not ether host 00:11:22:33:44:55"
	e, err := Open(Config{Interface: rx, Cores: 2, FanoutID: 28619, BPF: first, Options: Options{Packets: col}})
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
	for _, step := range []struct {
		expr string
		vid  uint16
	}{
		{first, 10},
		{vlanPairs(10, 27), 10},
		{vlanPairs(10, 15), 10},
		{vlanPairs(20, 15), 20},
		{vlanPairs(10, 37) + " and not ether broadcast", 10},
		{vlanPairs(20, 2), 20},
		{vlanPairs(10, 37) + " and not ether broadcast", 10},
		{vlanPairs(20, 320), 20},
		{longVLANHostExpr(600), 10},
		{vlanPairs(20, 15), 20},
	} {
		if err := e.SetBPF(step.expr); err != nil {
			t.Fatalf("SetBPF(%.40q): %v", step.expr, err)
		}
		col.reset()
		for _, vid := range []uint16{10, 20} {
			send(withVLANTCI(udpFrame(t, "10.0.0.1", "10.250.0.1", 40001, 1000, []byte("a")), vid))
			send(withVLANTCI(udpFrame(t, "10.250.0.2", "10.250.0.1", 40001, 1001, []byte("c")), vid))
		}
		for deadline := time.Now().Add(2 * time.Second); col.count() < 1 && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		got := col.reset()
		if len(got) != 1 {
			t.Fatalf("%.40q: captured %d frames, want 1", step.expr, len(got))
		}
		if vid, ok := frameVLAN(got[0]); !ok || vid != step.vid {
			t.Errorf("%.40q: captured vlan (%d, %v), want %d", step.expr, vid, ok, step.vid)
		}
	}
}

// While filters are replaced under traffic, every frame both match must be
// captured and none that neither matches.
func TestBPFVLANReplaceUnderTraffic(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{"short", vlanPairs(10, 4), vlanPairs(10, 5)},
		{"long", vlanPairs(10, 15), vlanPairs(10, 16)},
		{"uneven", vlanPairs(10, 2), vlanPairs(10, 37) + " and not ether broadcast"},
		{"non-vlan", vlanPairs(10, 27), "udp port 1000 and not src port 40002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, rx := newTestVeth(t)
			send := rawSender(t, tx)
			var filters [2]bpfFilter
			for i, expr := range []string{tc.a, tc.b} {
				f, err := compileBPFForInterface(rx, layers.LinkTypeEthernet, expr, true)
				if err != nil {
					t.Fatal(err)
				}
				filters[i] = f
			}
			col := &frameCollector{}
			e, err := Open(Config{Interface: rx, Cores: 1, FanoutID: 28621, BPF: tc.a, Options: Options{Packets: col}})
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

			replaced := make(chan error, 1)
			go func() {
				for i := 1; i <= 500; i++ {
					if err := e.setFilters(filters[i%2]); err != nil {
						replaced <- err
						return
					}
					time.Sleep(time.Millisecond)
				}
				replaced <- nil
			}()
			both := withVLANTCI(udpFrame(t, "10.0.0.1", "10.250.0.1", 40001, 1000, []byte("a")), 10)
			neither := [][]byte{
				withVLANTCI(udpFrame(t, "10.0.0.1", "10.250.0.1", 40002, 1000, []byte("b")), 20),
				udpFrame(t, "10.0.0.1", "10.250.0.1", 40002, 1000, []byte("b")),
			}
			sent := 0
			// Never outrun the ring, so any missing frame was filtered.
			drain := func(backlog int) {
				for deadline := time.Now().Add(5 * time.Second); sent-col.count() > backlog; time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("captured %d of %d frames, ring stats %+v", col.count(), sent, e.Stats())
					}
				}
			}
			for running := true; running; {
				select {
				case err := <-replaced:
					if err != nil {
						t.Fatal(err)
					}
					running = false
				default:
				}
				for i := 0; i < 100; i++ {
					send(both)
					send(neither[0])
					send(neither[1])
					sent++
				}
				drain(2000)
			}
			drain(0)
			time.Sleep(50 * time.Millisecond)
			extra := 0
			for _, f := range col.reset() {
				if vid, _ := frameVLAN(f); vid != 10 {
					extra++
				}
			}
			if extra > 0 {
				t.Errorf("captured %d frames neither filter matches", extra)
			}
		})
	}
}

// Frames can stay in the ring long after the filter they arrived under was
// replaced, by time or by number of replacements. They are still held to it.
func TestBPFVLANReplaceUnreadBlock(t *testing.T) {
	for _, tc := range []struct {
		name         string
		from, to     string
		send         []uint16 // before the replacement
		then         uint16   // after it
		want         []uint16
		blockTimeout time.Duration
		pause        time.Duration
		changes      int // further replacements in between
		fanout       uint16
	}{
		{"long to short", vlanPairs(10, 100), vlanPairs(10, 2), []uint16{10, 30}, 10, []uint16{10, 10}, 12 * time.Second, 11 * time.Second, 0, 28630},
		{"short to long", vlanPairs(10, 2), vlanPairs(20, 100), []uint16{10, 30}, 20, []uint16{10, 20}, 12 * time.Second, 11 * time.Second, 0, 28631},
		{"many changes", vlanPairs(10, 2), vlanPairs(20, 100), []uint16{10, 30}, 20, []uint16{10, 20}, 3 * time.Second, 0, 2 * judgeEpochs, 28632},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tx, rx := newTestVeth(t)
			send := rawSender(t, tx)
			var filters [2]bpfFilter
			for i, expr := range []string{tc.to, vlanPairs(20, 99)} {
				f, err := compileBPFForInterface(rx, layers.LinkTypeEthernet, expr, true)
				if err != nil {
					t.Fatal(err)
				}
				filters[i] = f
			}
			col := &frameCollector{}
			e, err := Open(Config{Interface: rx, Cores: 1, FanoutID: tc.fanout, BPF: tc.from, BlockTimeout: tc.blockTimeout, Options: Options{Packets: col}})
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
			frame := func(vid uint16) []byte {
				return withVLANTCI(udpFrame(t, "10.0.0.1", "10.250.0.1", 40001, 1000, []byte("a")), vid)
			}
			for _, vid := range tc.send {
				send(frame(vid))
			}
			for i := 0; i <= tc.changes; i++ {
				if err := e.setFilters(filters[i%2]); err != nil {
					t.Fatalf("replacement %d: %v", i, err)
				}
				if j := e.rings[0].judge.Load(); j != nil && len(j.epochs) > judgeEpochs {
					t.Fatalf("%d filters remembered", len(j.epochs))
				}
			}
			time.Sleep(tc.pause)
			send(frame(tc.then))
			for deadline := time.Now().Add(2*tc.blockTimeout + 5*time.Second); col.count() < len(tc.want) && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			var got []uint16
			for _, f := range col.reset() {
				vid, _ := frameVLAN(f)
				got = append(got, vid)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("captured vlans %v, want %v", got, tc.want)
			}
		})
	}
}

// Without traffic nothing is unread, so the reader never holds changes up.
func TestBPFVLANReplaceUnreadBlockRepeatedly(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pairs  []int // length of each filter in turn
		fanout uint16
	}{
		{"kernel only", []int{2, 2, 2}, 28633},
		{"then user space", []int{2, 2, 100}, 28634},
		{"several, then user space", []int{2, 2, 2, 2, 100}, 28635},
		{"user space and back", []int{2, 2, 100, 2, 2}, 28636},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tx, rx := newTestVeth(t)
			send := rawSender(t, tx)
			col := &frameCollector{}
			vid := func(i int) uint16 { return uint16(10 * (i + 1)) }
			e, err := Open(Config{Interface: rx, Cores: 1, FanoutID: tc.fanout, BPF: vlanPairs(int(vid(0)), tc.pairs[0]), BlockTimeout: 2 * time.Second, Options: Options{Packets: col}})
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
			var want []uint16
			for i, n := range tc.pairs {
				if i > 0 {
					if err := e.SetBPF(vlanPairs(int(vid(i)), n)); err != nil {
						t.Fatal(err)
					}
				}
				// Under each filter, send a frame for every one of them.
				for k := range tc.pairs {
					send(withVLANTCI(udpFrame(t, "10.0.0.1", "10.250.0.1", 40001, 1000, []byte("a")), vid(k)))
				}
				want = append(want, vid(i))
			}
			for deadline := time.Now().Add(10 * time.Second); col.count() < len(want) && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			var got []uint16
			for _, f := range col.reset() {
				v, _ := frameVLAN(f)
				got = append(got, v)
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("captured vlans %v, want %v", got, want)
			}
		})
	}
}

func TestBPFReplaceOnIdleRing(t *testing.T) {
	_, rx := newTestVeth(t)
	e, err := Open(Config{Interface: rx, Cores: 1, FanoutID: 28629, BPF: vlanPairs(10, 100), BlockTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	var filters [2]bpfFilter
	for i := range filters {
		if filters[i], err = compileBPFForInterface(rx, layers.LinkTypeEthernet, vlanPairs(20, 99+i), true); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2*judgeEpochs; i++ {
		if err := e.setFilters(filters[i%2]); err != nil {
			t.Fatalf("replacement %d: %v", i, err)
		}
	}
}

func TestBPFInboundOutboundUserSpace(t *testing.T) {
	tx, rx := newTestVeth(t)
	send := rawSender(t, tx)
	// Offline program stays within BPF_MAXINSNS while the merged VLAN program
	// exceeds BPF_MAXINSNS, forcing user-space judge evaluation (exact=false)
	// regardless of net.core.optmem_max.
	longVLAN := vlanPairs(10, 280)
	matchFrame := withVLANTCI(udpFrame(t, "10.0.0.1", "10.250.0.1", 40001, 1000, []byte("a")), 10)

	for _, tc := range []struct {
		name     string
		iface    string
		expr     string
		want     int
		fanoutID uint16
	}{
		{"rx_inbound", rx, "inbound and " + longVLAN, 1, 28640},
		{"rx_outbound", rx, "outbound and " + longVLAN, 0, 28641},
		{"tx_outbound", tx, "outbound and " + longVLAN, 1, 28642},
		{"tx_inbound", tx, "inbound and " + longVLAN, 0, 28643},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offline, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, bpfSnapLen, tc.expr)
			if err != nil {
				t.Fatalf("offline compile: %v", err)
			}
			if len(offline) > unix.BPF_MAXINSNS {
				t.Fatalf("offline prog len = %d, want <= %d", len(offline), unix.BPF_MAXINSNS)
			}
			col := &frameCollector{}
			e, err := Open(Config{Interface: tc.iface, Cores: 1, FanoutID: tc.fanoutID, BPF: tc.expr, Options: Options{Packets: col}})
			if err != nil {
				t.Fatal(err)
			}
			if got := len(e.rings[0].filter.prog); got <= unix.BPF_MAXINSNS {
				e.close()
				t.Fatalf("merged prog len = %d, want > %d so kernel rejects regardless of optmem_max", got, unix.BPF_MAXINSNS)
			}
			if e.rings[0].exact {
				e.close()
				t.Fatalf("expected user-space judge (exact=false), got exact=true (prog len %d)", len(e.rings[0].filter.prog))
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

			send(matchFrame)
			for deadline := time.Now().Add(2 * time.Second); col.count() < tc.want && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			if got := col.count(); got != tc.want {
				t.Fatalf("captured %d frames, want %d", got, tc.want)
			}
		})
	}
}

func TestCompileBPFRawLink(t *testing.T) {
	for _, expr := range []string{"not port 22", "tcp port 80", "host 10.0.0.1", "not udp port 22"} {
		prog, err := compileBPF(layers.LinkTypeRaw, expr)
		if err != nil {
			t.Fatalf("compileBPF(LinkTypeRaw, %q): %v", expr, err)
		}
		if len(prog) == 0 {
			t.Fatalf("compileBPF(LinkTypeRaw, %q) returned empty program", expr)
		}
	}
	if _, err := compileBPF(layers.LinkTypeRaw, "vlan 10"); err == nil {
		t.Fatal("compileBPF(LinkTypeRaw, \"vlan 10\") succeeded, want error")
	}

	prog, err := compileBPF(layers.LinkTypeRaw, "not udp port 22")
	if err != nil {
		t.Fatal(err)
	}
	// Strip the 14-byte Ethernet header to obtain raw IP packets.
	rawUDP22 := udpFrame(t, "10.0.0.1", "10.0.0.2", 40001, 22, []byte("a"))[14:]
	rawUDP53 := udpFrame(t, "10.0.0.1", "10.0.0.2", 40001, 53, []byte("b"))[14:]
	if runBPF(prog, rawUDP22, uint32(len(rawUDP22)), false, 0, 0) {
		t.Error("not udp port 22 accepted raw UDP/22 packet")
	}
	if !runBPF(prog, rawUDP53, uint32(len(rawUDP53)), false, 0, 0) {
		t.Error("not udp port 22 dropped raw UDP/53 packet")
	}
}

var testWireGuardSeq atomic.Uint32

// newTestWireGuard creates a fresh wireguard interface with a unique name
// without deleting any pre-existing interface, and removes it only if creation
// succeeded.
func newTestWireGuard(t *testing.T) string {
	t.Helper()
	return newTestWireGuardWithSeq(t, &testWireGuardSeq)
}

func newTestWireGuardWithSeq(t *testing.T, counter *atomic.Uint32) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for wireguard interface and AF_PACKET")
	}
	pid := os.Getpid() & 0xffff
	for attempt := 0; attempt < 32; attempt++ {
		seq := counter.Add(1) & 0xff
		iface := fmt.Sprintf("omwg%04x%02x", pid, seq)
		if _, err := net.InterfaceByName(iface); err == nil {
			continue
		}
		if out, err := exec.Command("ip", "link", "add", iface, "type", "wireguard").CombinedOutput(); err != nil {
			if strings.Contains(string(out), "File exists") {
				continue
			}
			t.Skipf("wireguard interface unavailable: %v %s", err, strings.TrimSpace(string(out)))
		}
		t.Cleanup(func() { exec.Command("ip", "link", "del", iface).Run() })
		if out, err := exec.Command("ip", "link", "set", iface, "up").CombinedOutput(); err != nil {
			t.Fatalf("ip link set %s up: %v %s", iface, err, out)
		}
		return iface
	}
	t.Fatal("could not allocate unique wireguard interface name")
	return ""
}

func TestNewTestWireGuardPreservesExisting(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for dummy/wireguard interfaces")
	}
	var seq atomic.Uint32
	pid := os.Getpid() & 0xffff
	var existing string
	for start := uint32(0x80); start < 0xf0; start++ {
		cand := fmt.Sprintf("omwg%04x%02x", pid, (start+1)&0xff)
		if _, err := net.InterfaceByName(cand); err == nil {
			continue
		}
		out, err := exec.Command("ip", "link", "add", cand, "type", "dummy").CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "File exists") {
				continue
			}
			t.Skipf("dummy interface unavailable: %v %s", err, strings.TrimSpace(string(out)))
		}
		seq.Store(start)
		existing = cand
		break
	}
	if existing == "" {
		t.Fatal("could not create pre-existing dummy interface")
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", existing).Run() })
	t.Cleanup(func() {
		if _, err := net.InterfaceByName(existing); err != nil {
			t.Errorf("pre-existing interface %s was deleted: %v", existing, err)
		}
	})

	got := newTestWireGuardWithSeq(t, &seq)
	if got == existing {
		t.Fatalf("reused pre-existing interface %s", existing)
	}
}

func TestBPFRawInterface(t *testing.T) {
	iface := newTestWireGuard(t)

	link, err := interfaceLink(iface)
	if err != nil {
		t.Fatal(err)
	}
	if link != layers.LinkTypeRaw {
		t.Fatalf("interfaceLink(%s) = %v, want %v", iface, link, layers.LinkTypeRaw)
	}
	if err := CheckBPF(iface, "not port 22"); err != nil {
		t.Fatalf("CheckBPF(%s, \"not port 22\"): %v", iface, err)
	}
	if err := CheckBPF(iface, "vlan 10"); err == nil {
		t.Fatalf("CheckBPF(%s, \"vlan 10\") = nil, want error", iface)
	}

	e, err := Open(Config{Interface: iface, Cores: 1, FanoutID: 28644, BPF: "not udp port 22"})
	if err != nil {
		t.Fatalf("Open(%s): %v", iface, err)
	}
	defer e.close()
	if got := e.rings[0].link; got != layers.LinkTypeRaw {
		t.Fatalf("ring link = %v, want %v", got, layers.LinkTypeRaw)
	}
	if err := e.SetBPF("udp port 53"); err != nil {
		t.Fatalf("SetBPF(%s, \"udp port 53\"): %v", iface, err)
	}
}
