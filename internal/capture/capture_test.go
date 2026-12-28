package capture

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/pipeline"
)

var (
	macA = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	macB = net.HardwareAddr{2, 0, 0, 0, 0, 2}
)

func frame(t testing.TB, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// udpFrame builds an Ethernet/IP/UDP frame; v6 selects IPv6 addresses.
func udpFrame(t testing.TB, src, dst string, sport, dport uint16, payload []byte) []byte {
	eth := &layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	s, d := net.ParseIP(src), net.ParseIP(dst)
	if s.To4() == nil {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: s, DstIP: d}
		udp.SetNetworkLayerForChecksum(ip)
		return frame(t, eth, ip, udp, gopacket.Payload(payload))
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: s.To4(), DstIP: d.To4()}
	udp.SetNetworkLayerForChecksum(ip)
	return frame(t, eth, ip, udp, gopacket.Payload(payload))
}

func dnsQuery(t testing.TB, id uint16, response bool) []byte {
	msg := &layers.DNS{ID: id, QR: response, RD: true, Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if response {
		msg.Answers = []layers.DNSResourceRecord{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: net.IPv4(93, 184, 216, 34)}}
	}
	return frame(t, msg)
}

func TestFlowHashSymmetric(t *testing.T) {
	for _, p := range [][2]string{{"10.0.0.1", "10.0.0.2"}, {"2001:db8::1", "2001:db8::2"}, {"10.0.0.1", "10.0.0.1"}} {
		fwd := FlowHash(udpFrame(t, p[0], p[1], 40000, 53, nil), layers.LinkTypeEthernet)
		rev := FlowHash(udpFrame(t, p[1], p[0], 53, 40000, nil), layers.LinkTypeEthernet)
		other := FlowHash(udpFrame(t, p[0], p[1], 40001, 53, nil), layers.LinkTypeEthernet)
		if fwd != rev || fwd == other {
			t.Fatalf("%v: fwd=%x rev=%x other port=%x", p, fwd, rev, other)
		}
	}
}

func TestFlowHashVLANAndFragments(t *testing.T) {
	plain := udpFrame(t, "10.0.0.1", "10.0.0.2", 1000, 2000, nil)
	tagged := append(append(append([]byte{}, plain[:12]...), 0x81, 0x00, 0x00, 0x05), plain[12:]...)
	if FlowHash(plain, layers.LinkTypeEthernet) != FlowHash(tagged, layers.LinkTypeEthernet) {
		t.Fatal("VLAN tag changed the hash")
	}
	if FlowHash(plain, layers.LinkTypeEthernet) != FlowHash(plain[14:], layers.LinkTypeRaw) {
		t.Fatal("raw IP and Ethernet differ")
	}
	// Both fragments of one datagram hash by address only.
	first := append([]byte{}, plain...)
	first[14+6] = 0x20 // MF
	later := udpFrame(t, "10.0.0.1", "10.0.0.2", 7, 9, nil)
	later[14+7] = 0x10 // offset 16
	if FlowHash(first, layers.LinkTypeEthernet) != FlowHash(later, layers.LinkTypeEthernet) {
		t.Fatal("fragments of one datagram split")
	}
	if FlowHash([]byte{1, 2, 3}, layers.LinkTypeEthernet) != 0 {
		t.Fatal("non-IP frame must hash to 0")
	}
}

func TestFlowHashIPv6ExtensionHeaders(t *testing.T) {
	const src, dst = "2001:db8::1", "2001:db8::2"
	// with inserts extension headers between the IPv6 header and UDP, whose
	// next header field is the first byte of the last one.
	with := func(raw []byte, first byte, ext ...byte) []byte {
		out := append(append(append([]byte{}, raw[:54]...), ext...), raw[54:]...)
		out[14+6] = first
		return out
	}
	hash := func(raw []byte) uint32 { return FlowHash(raw, layers.LinkTypeEthernet) }
	fwd := udpFrame(t, src, dst, 40000, 53, nil)
	rev := udpFrame(t, dst, src, 53, 40000, nil)
	other := udpFrame(t, src, dst, 40001, 53, nil)
	for _, c := range []struct {
		name  string
		first byte
		ext   []byte
	}{
		{"hop-by-hop", 0, []byte{17, 0, 1, 4, 0, 0, 0, 0}},
		{"routing", 43, []byte{17, 0, 0, 0, 0, 0, 0, 0}},
		{"destination options", 60, []byte{17, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"authentication", 51, []byte{17, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"chain", 0, []byte{60, 0, 1, 4, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0}},
	} {
		if h := hash(with(fwd, c.first, c.ext...)); h != hash(fwd) || h != hash(rev) {
			t.Errorf("%s: the header changed the hash", c.name)
		}
		if hash(with(fwd, c.first, c.ext...)) == hash(with(other, c.first, c.ext...)) {
			t.Errorf("%s: ports ignored", c.name)
		}
	}

	// Fragments hash by address only, also behind another header.
	frag := with(fwd, 44, 17, 0, 0, 1, 0, 0, 0, 1)
	later := with(other, 44, 17, 0, 0, 8, 0, 0, 0, 1)
	behind := with(other, 0, 44, 0, 1, 4, 0, 0, 0, 0, 17, 0, 0, 8, 0, 0, 0, 1)
	if hash(frag) != hash(later) || hash(frag) != hash(behind) {
		t.Error("fragments of one address pair split")
	}

	// A header cut off by the snap length has no ports to read.
	for n := 54; n < 54+16; n++ {
		hash(with(fwd, 60, 17, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)[:n])
	}
}

// recorder is a PacketSink and EventSink that remembers which core saw what.
type recorder struct {
	mu       sync.Mutex
	flowCore map[uint32]map[int]int
	events   map[string]int
}

func newRecorder() *recorder {
	return &recorder{flowCore: map[uint32]map[int]int{}, events: map[string]int{}}
}

func (r *recorder) WritePacket(core int, ci gopacket.CaptureInfo, link layers.LinkType, data []byte) error {
	h := FlowHash(data, link)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.flowCore[h] == nil {
		r.flowCore[h] = map[int]int{}
	}
	r.flowCore[h][core]++
	return nil
}

func (r *recorder) WriteEvent(core int, e *shark.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events[e.Protocol]++
	return nil
}

func (r *recorder) WriteFlow(int, *pipeline.FlowRecord) error { return nil }
func (r *recorder) Close() error                              { return nil }

func TestWorkerEmitsEvents(t *testing.T) {
	rec := newRecorder()
	w, err := NewWorker(3, Options{Packets: rec, Events: rec, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Unix(1700000000, 0)
	for i, raw := range [][]byte{
		udpFrame(t, "10.0.0.1", "10.0.0.2", 40000, 53, dnsQuery(t, 7, false)),
		udpFrame(t, "10.0.0.2", "10.0.0.1", 53, 40000, dnsQuery(t, 7, true)),
	} {
		w.Feed(raw, gopacket.CaptureInfo{Timestamp: ts.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	s := w.Stats()
	if s.Packets != 2 || s.FeedErrors != 0 || s.SinkErrors != 0 || s.Events == 0 || rec.events["dns"] == 0 {
		t.Fatalf("stats %+v events %v", s, rec.events)
	}
	if len(rec.flowCore) != 1 || rec.flowCore[FlowHash(udpFrame(t, "10.0.0.1", "10.0.0.2", 40000, 53, nil), layers.LinkTypeEthernet)][3] != 2 {
		t.Fatalf("packet sink saw %v", rec.flowCore)
	}
}

// plainSink counts without synchronization so the race detector flags any
// sink calls of one core that are not ordered.
type plainSink struct {
	calls int // shared by both methods, as a store's per-core state is
	tcp   int // events of the idle TCP flows
}

func (s *plainSink) WritePacket(int, gopacket.CaptureInfo, layers.LinkType, []byte) error {
	s.calls++
	return nil
}
func (s *plainSink) WriteEvent(_ int, e *shark.Event) error {
	s.calls++
	if e.Transport == "tcp" {
		s.tcp++
	}
	return nil
}
func (s *plainSink) WriteFlow(int, *pipeline.FlowRecord) error { return nil }
func (s *plainSink) Close() error                              { return nil }

// Live idle expiry retires flows from shark's own goroutine; its events must
// still be ordered with the core's packet writes. Run with -race.
func TestWorkerSerializesIdleExpiry(t *testing.T) {
	sink := &plainSink{}
	idle := pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{AllowIncomplete: true, IdleTimeout: 5 * time.Millisecond})
	w, err := NewWorker(0, Options{Packets: sink, Events: sink, Shark: []shark.CaptureOption{idle}})
	if err != nil {
		t.Fatal(err)
	}
	feed := func(raw []byte) {
		w.Feed(raw, gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet)
	}
	eth := &layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4}
	for i := 0; i < 20; i++ {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{10, 1, 0, byte(i)}, DstIP: net.IP{10, 2, 0, 1}}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 80, Seq: 1, ACK: true, PSH: true, Window: 512}
		tcp.SetNetworkLayerForChecksum(ip)
		feed(frame(t, eth, ip, tcp, gopacket.Payload("GET /x HTTP/1.1\r\nHost: a\r\n")))
	}
	// Keep writing packets while the flows expire. Reading the sink here
	// would add synchronization and hide the race.
	for i := 0; i < 100; i++ {
		feed(udpFrame(t, "10.3.0.1", "10.3.0.2", uint16(1000+i), 9, []byte("x")))
		time.Sleep(time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n := sink.tcp; n < 20 {
		t.Fatalf("idle expiry emitted %d TCP events", n)
	}
}
