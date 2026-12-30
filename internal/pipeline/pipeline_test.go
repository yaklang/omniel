package pipeline

import (
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func TestIPProtocol(t *testing.T) {
	cases := []struct {
		name string
		want layers.IPProtocol
	}{
		{"tcp", layers.IPProtocolTCP},
		{"udp", layers.IPProtocolUDP},
		{"sctp", layers.IPProtocolSCTP},
		{"icmp", layers.IPProtocolICMPv4},
		{"icmp6", layers.IPProtocolICMPv6},
		{"ICMPv6", layers.IPProtocolICMPv6},
		{"igmp", layers.IPProtocolIGMP},
		{"rsvp", 46},
		{"ospf", layers.IPProtocolOSPF},
		{"pim", 103},
		{"vrrp", layers.IPProtocolVRRP},
		{"l2tp", 115},
		{"gre", 0},
	}
	for _, c := range cases {
		if got := IPProtocol(c.name); got != c.want {
			t.Errorf("IPProtocol(%q) = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestCanonicalTransport(t *testing.T) {
	cases := map[string]string{
		"tcp":    "tcp",
		"ICMPv6": "icmp6",
		"icmp6":  "icmp6",
		"46":     "rsvp",
		"103":    "pim",
		"115":    "l2tp",
		"IGMP":   "igmp",
	}
	for in, want := range cases {
		if got := CanonicalTransport(in); got != want {
			t.Errorf("CanonicalTransport(%q) = %q, want %q", in, got, want)
		}
	}
}

// Vectors from https://github.com/corelight/pycommunityid
func TestCommunityID(t *testing.T) {
	ip := netip.MustParseAddr
	cases := []struct {
		transport    string
		src, dst     string
		sport, dport uint16
		want         string
	}{
		{"tcp", "128.232.110.120", "66.35.250.204", 34855, 80, "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
		{"udp", "10.20.1.31", "207.158.192.40", 53, 53, "1:Su9/8LDmfvzhr3e66UCQD2s8CeA="},
		{"tcp", "::ffff:127.0.0.1", "127.0.0.1", 59262, 18443, "1:Sn7PCqJ+A7jFwVox49YIJjZDaZ8="},
		{"icmp", "192.168.0.89", "192.168.0.1", 8, 0, "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="},
		{"icmpv6", "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 135, 0, "1:dGHyGvjMfljg6Bppwm3bg0LO8TY="},
		{"gre", "10.0.0.1", "10.0.0.2", 0, 0, ""},
	}
	for _, c := range cases {
		fwd := CommunityID(c.transport, ip(c.src), ip(c.dst), c.sport, c.dport)
		if fwd != c.want {
			t.Errorf("%s %s:%d -> %s:%d = %s, want %s", c.transport, c.src, c.sport, c.dst, c.dport, fwd, c.want)
		}
	}
	if CommunityID("tcp", netip.Addr{}, ip("10.0.0.1"), 1, 2) != "" {
		t.Error("invalid address hashed")
	}
}
