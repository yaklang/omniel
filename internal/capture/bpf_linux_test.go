package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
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

func withVLAN(raw []byte, vid uint16) []byte {
	out := make([]byte, 0, len(raw)+4)
	out = append(out, raw[:12]...)
	out = append(out, 0x81, 0x00, byte(vid>>8), byte(vid))
	out = append(out, raw[12:]...)
	return out
}

func frameVLAN(raw []byte) (uint16, bool) {
	if len(raw) < 16 || binary.BigEndian.Uint16(raw[12:14]) != 0x8100 {
		return 0, false
	}
	return binary.BigEndian.Uint16(raw[14:16]) & 0x0fff, true
}

// VLAN filters must match tags offloaded out of the Ethernet header by the NIC.
func TestBPFVLANOffload(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for veth and AF_PACKET")
	}
	tx, rx := "om10a", "om10b"
	exec.Command("ip", "link", "del", tx).Run()
	if out, err := exec.Command("ip", "link", "add", tx, "type", "veth", "peer", "name", rx).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", tx).Run() })
	for _, n := range []string{tx, rx} {
		os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/disable_ipv6", []byte("1"), 0)
		exec.Command("ip", "link", "set", n, "up").Run()
	}

	col := &frameCollector{}
	e, err := Open(Config{Interface: rx, Cores: 1, FanoutID: 28610, BPF: "vlan 10", Options: Options{Packets: col}})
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
	vlan10p53 := withVLAN(udpFrame(t, "10.10.0.2", "10.10.0.53", 40002, 53, []byte("b")), 10)
	vlan10p54 := withVLAN(udpFrame(t, "10.10.0.3", "10.10.0.54", 40003, 54, []byte("c")), 10)
	vlan20p53 := withVLAN(udpFrame(t, "10.10.0.4", "10.10.0.53", 40004, 53, []byte("d")), 20)

	sendBatch := func() {
		send(untagged53)
		send(vlan10p53)
		send(vlan10p54)
		send(vlan20p53)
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

	expect("vlan 10", 2, func(frames [][]byte) {
		for i, f := range frames {
			vid, ok := frameVLAN(f)
			if !ok || vid != 10 {
				t.Fatalf("vlan 10 frame %d: vlan=(%d, %v), want (10, true)", i, vid, ok)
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
	expect("vlan 10 and udp port 53", 1, func(frames [][]byte) {
		vid, ok := frameVLAN(frames[0])
		if !ok || vid != 10 {
			t.Fatalf("vlan 10 and udp port 53: vlan=(%d, %v), want (10, true)", vid, ok)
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

	if err := e.SetBPF("udp port 53 and not vlan 10"); err != nil {
		t.Fatal(err)
	}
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
}

func TestHasInlineVLANCheck(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want bool
	}{
		{"vlan", true},
		{"vlan 10", true},
		{"not vlan 10", true},
		{"vlan 10 and udp port 53", true},
		{"udp port 53", false},
		{"ether proto 0x8100", false},
	} {
		ins, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, bpfSnapLen, tc.expr)
		if err != nil {
			t.Fatalf("compile %q: %v", tc.expr, err)
		}
		if got := hasInlineVLANCheck(ins); got != tc.want {
			t.Errorf("hasInlineVLANCheck(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
	if os.Geteuid() != 0 {
		if _, err := compileBPFForInterface("nonexistent0", layers.LinkTypeEthernet, "vlan 10", true); err == nil {
			t.Fatal("VLAN filter compiled without a live pcap handle")
		}
		if _, err := compileBPFForInterface("nonexistent0", layers.LinkTypeEthernet, "udp port 53", true); err != nil {
			t.Fatalf("non-VLAN filter failed without a live pcap handle: %v", err)
		}
	}
}
