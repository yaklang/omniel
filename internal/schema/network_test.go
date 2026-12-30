package schema

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
)

// checksummed stores the Internet checksum of b at offset at.
func checksummed(b []byte, at int) []byte {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(b[at:], ^uint16(sum))
	return b
}

// Protocols directly above IP have the Community ID of their conn row.
func TestNetworkProtocolsShareConnCommunityID(t *testing.T) {
	for _, c := range []struct {
		protocol string
		number   layers.IPProtocol
		dst      string
		payload  []byte
	}{
		{"igmp", 2, "224.0.0.251", checksummed([]byte{0x16, 0, 0, 0, 224, 0, 0, 251}, 2)},
		{"rsvp", 46, "10.0.0.2", []byte{0x10, 5, 0, 0, 64, 0, 0, 32,
			0, 12, 1, 1, 10, 0, 0, 2, 17, 0, 0x13, 0x88, // SESSION
			0, 12, 3, 1, 10, 0, 0, 1, 0, 0, 0, 1}}, // RSVP_HOP
		{"ospf", 89, "224.0.0.5", checksummed([]byte{2, 1, 0, 44, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			255, 255, 255, 0, 0, 10, 2, 1, 0, 0, 0, 40, 0, 0, 0, 0, 0, 0, 0, 0}, 12)},
		{"pim", 103, "224.0.0.13", checksummed([]byte{0x20, 0, 0, 0, 0, 1, 0, 2, 0, 105}, 2)},
		{"vrrp", 112, "224.0.0.18", checksummed([]byte{0x21, 1, 100, 1, 0, 1, 0, 0, 10, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0}, 6)},
		{"l2tp", 115, "10.0.0.2", []byte{0, 0, 0, 0, 0xc8, 3, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0x80, 8, 0, 0, 0, 0, 0, 6}}, // HELLO
	} {
		t.Run(c.protocol, func(t *testing.T) {
			r, err := pcapgo.NewReader(lanCapture(t, []gopacket.SerializableLayer{
				&layers.Ethernet{SrcMAC: hostMAC, DstMAC: serverMAC, EthernetType: layers.EthernetTypeIPv4},
				&layers.IPv4{Version: 4, TTL: 255, Protocol: c.number, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.ParseIP(c.dst)},
				gopacket.Payload(c.payload),
			}))
			if err != nil {
				t.Fatal(err)
			}
			data, ci, err := r.ReadPacketData()
			if err != nil {
				t.Fatal(err)
			}
			m, rows := collect()
			m.ProtocolEventsPerSec = 10
			w, err := capture.NewWorker(0, capture.Options{Events: mapperSink{m}, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
			if err != nil {
				t.Fatal(err)
			}
			w.Feed(data, ci, r.LinkType())
			w.Close()
			m.Close()
			var conn *Conn
			var event *ProtocolEvent
			for _, row := range *rows {
				switch r := row.(type) {
				case *Conn:
					conn = r
				case *ProtocolEvent:
					event = r
				}
			}
			if conn == nil || event == nil {
				t.Fatalf("conn %+v, event %+v, undecoded %d", conn, event, m.Undecoded)
			}
			if event.Protocol != c.protocol || conn.CommunityID == "" || event.CommunityID != conn.CommunityID {
				t.Errorf("%s event has Community ID %q, conn %q", event.Protocol, event.CommunityID, conn.CommunityID)
			}
			if event.Transport != conn.Transport || event.Transport != c.protocol {
				t.Errorf("%s event transport = %q, conn transport = %q, want %q", c.protocol, event.Transport, conn.Transport, c.protocol)
			}
		})
	}

	t.Run("icmpv6", func(t *testing.T) {
		srcIP := net.ParseIP("2001:db8::1")
		dstIP := net.ParseIP("2001:db8::2")
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolICMPv6, SrcIP: srcIP, DstIP: dstIP}
		icmp6 := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)}
		icmp6.SetNetworkLayerForChecksum(ip6)
		r, err := pcapgo.NewReader(lanCapture(t, []gopacket.SerializableLayer{
			&layers.Ethernet{SrcMAC: hostMAC, DstMAC: serverMAC, EthernetType: layers.EthernetTypeIPv6},
			ip6,
			icmp6,
			&layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1},
		}))
		if err != nil {
			t.Fatal(err)
		}
		data, ci, err := r.ReadPacketData()
		if err != nil {
			t.Fatal(err)
		}
		m, rows := collect()
		m.ProtocolEventsPerSec = 10
		w, err := capture.NewWorker(0, capture.Options{Events: mapperSink{m}, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
		if err != nil {
			t.Fatal(err)
		}
		w.Feed(data, ci, r.LinkType())
		w.Close()
		m.Close()
		var conn *Conn
		var event *ProtocolEvent
		for _, row := range *rows {
			switch r := row.(type) {
			case *Conn:
				conn = r
			case *ProtocolEvent:
				event = r
			}
		}
		if conn == nil || event == nil {
			t.Fatalf("conn %+v, event %+v, undecoded %d", conn, event, m.Undecoded)
		}
		if event.Protocol != "icmpv6" || conn.CommunityID == "" || event.CommunityID != conn.CommunityID {
			t.Errorf("icmpv6 event has Community ID %q, conn %q", event.CommunityID, conn.CommunityID)
		}
		if event.Transport != conn.Transport || event.Transport != "icmp6" {
			t.Errorf("icmpv6 event transport = %q, conn transport = %q, want %q", event.Transport, conn.Transport, "icmp6")
		}
	})
}
