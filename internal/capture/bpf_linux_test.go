package capture

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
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
