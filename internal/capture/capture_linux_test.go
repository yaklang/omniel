package capture

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"golang.org/x/sys/unix"
)

// veth creates a veth pair and returns the peer to send on and the end to
// capture on. Needs CAP_NET_ADMIN; run with sudo.
func veth(t *testing.T) (tx, rx string) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for veth and AF_PACKET")
	}
	tx, rx = "omniel-t0", "omniel-t1"
	ip := func(args ...string) {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", tx).Run()
	ip("link", "add", tx, "type", "veth", "peer", "name", rx)
	t.Cleanup(func() { exec.Command("ip", "link", "del", tx).Run() })
	for _, n := range []string{tx, rx} {
		// No IPv6 autoconf chatter in the counts.
		os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/disable_ipv6", []byte("1"), 0)
		ip("link", "set", n, "up")
	}
	return tx, rx
}

func rawSender(t *testing.T, name string) func([]byte) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	to := &unix.SockaddrLinklayer{Ifindex: iface.Index, Halen: 6}
	return func(b []byte) {
		if err := unix.Sendto(fd, b, 0, to); err != nil {
			t.Fatal(err)
		}
	}
}

// Both directions of every flow must reach the same core, and each flow's
// DNS exchange must decode there.
func TestFanoutKeepsFlowsOnOneCore(t *testing.T) {
	tx, rx := veth(t)
	rec := newRecorder()
	// Not DefaultFanoutID: a running omniel may own that group.
	e, err := Open(Config{Interface: rx, Cores: 4, FanoutID: uint16(os.Getpid()), Options: Options{Packets: rec, Events: rec}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()

	send := rawSender(t, tx)
	const flows = 64
	for i := 0; i < flows; i++ {
		client := fmt.Sprintf("10.9.%d.%d", i/200, i%200+1)
		port := uint16(40000 + i)
		send(udpFrame(t, client, "10.9.255.53", port, 53, dnsQuery(t, uint16(i), false)))
		send(udpFrame(t, "10.9.255.53", client, 53, port, dnsQuery(t, uint16(i), true)))
	}
	deadline := time.Now().Add(5 * time.Second)
	for total(e).Packets < 2*flows && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	sum, used := total(e), 0
	for _, s := range e.Stats() {
		if s.Packets > 0 {
			used++
		}
	}
	if sum.Packets != 2*flows || sum.Drops != 0 || sum.FeedErrors != 0 || used < 2 {
		t.Fatalf("total %+v, %d cores used", sum, used)
	}
	for h, cores := range rec.flowCore {
		if len(cores) != 1 {
			t.Errorf("flow %x split across cores %v", h, cores)
		}
	}
	if rec.events["dns"] < flows {
		t.Fatalf("dns events %d, want >= %d", rec.events["dns"], flows)
	}
	if sum.Flows != flows {
		t.Fatalf("flow records %d, want %d", sum.Flows, flows)
	}
}

// Flows that are active while the group fills up must reach one core each.
func TestOpenKeepsActiveFlowsOnOneCore(t *testing.T) {
	tx, rx := veth(t)
	rec := newRecorder()
	type opened struct {
		e   *Engine
		err error
	}
	ready := make(chan opened, 1)
	go func() {
		e, err := Open(Config{Interface: rx, Cores: 8, FanoutID: uint16(os.Getpid()), Blocks: 8, Options: Options{Packets: rec}})
		ready <- opened{e, err}
	}()

	send := rawSender(t, tx)
	const flows = 8
	var frames [flows][]byte
	for i := range frames {
		frames[i] = udpFrame(t, "10.9.0.1", "10.9.255.53", uint16(40000+i), 9, []byte("x"))
	}
	sendAll := func() {
		for _, f := range frames {
			send(f)
		}
	}
	var o opened
	for o.e == nil && o.err == nil {
		sendAll()
		select {
		case o = <-ready:
		default:
		}
	}
	if o.err != nil {
		t.Fatal(o.err)
	}
	sendAll() // every ring is open: each flow must show up

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.e.Run(ctx) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(rec.flowCore) != flows {
		t.Errorf("captured %d flows, want %d", len(rec.flowCore), flows)
	}
	for h, cores := range rec.flowCore {
		if len(cores) != 1 {
			t.Errorf("flow %x split across cores %v", h, cores)
		}
	}
}

func total(e *Engine) CoreStats {
	var s CoreStats
	for _, c := range e.Stats() {
		s.Add(c)
	}
	return s
}

func TestRingFailureStopsOtherCores(t *testing.T) {
	// A pipe with no writer returns POLLHUP without needing CAP_NET_RAW.
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	unix.Close(fds[1])
	e := &Engine{}
	for i, fd := range []int{fds[0], -1} {
		w, err := NewWorker(i, Options{})
		if err != nil {
			t.Fatal(err)
		}
		e.workers = append(e.workers, w)
		e.rings = append(e.rings, &ring{fd: fd, mem: make([]byte, 128)})
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ring failure lost")
		}
	case <-ctx.Done():
		t.Fatal("capture did not stop after a ring failed")
	}
}

func TestFanoutIDZeroIsKept(t *testing.T) {
	if c := withDefaults(Config{FanoutID: 0}); c.FanoutID != 0 {
		t.Fatalf("fanout ID 0 became %d", c.FanoutID)
	}
}

type cancelSink struct {
	plainSink
	cancel context.CancelFunc
}

func (s *cancelSink) WritePacket(int, gopacket.CaptureInfo, layers.LinkType, []byte) error {
	s.calls++
	s.cancel()
	return nil
}

func TestRunDrainsReadyBlocks(t *testing.T) {
	tx, rx := veth(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := &cancelSink{cancel: cancel}
	e, err := Open(Config{Interface: rx, Cores: 1, FanoutID: uint16(os.Getpid()), Blocks: 4,
		BlockSize: os.Getpagesize(), Options: Options{Packets: sink}})
	if err != nil {
		t.Fatal(err)
	}
	// Queue one packet per block. The sink cancels during the first walk.
	send := rawSender(t, tx)
	r := e.rings[0]
	for i := 0; i < 3; i++ {
		send(udpFrame(t, "192.0.2.1", "192.0.2.2", 1234, 4321, nil))
		deadline := time.Now().Add(time.Second)
		for r.readyBlocks() <= i {
			if time.Now().After(deadline) {
				e.close()
				t.Fatalf("block %d did not become ready", i)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if sink.calls != 3 {
		t.Fatalf("delivered %d packets, want 3", sink.calls)
	}
}
