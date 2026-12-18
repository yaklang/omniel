package schema

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
)

// IP protocol numbers used by Community ID.
const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
	ProtoSCTP   = 132
)

// CommunityID returns the Community ID v1 (seed 0) of a flow. The result is
// the same for both directions.
func CommunityID(proto uint8, src netip.Addr, sport uint16, dst netip.Addr, dport uint16) string {
	src, dst = src.Unmap(), dst.Unmap()
	if c := dst.Compare(src); c < 0 || c == 0 && dport < sport {
		src, dst, sport, dport = dst, src, dport, sport
	}
	var buf [2 + 16 + 16 + 2 + 4]byte
	b := append(buf[:2], src.AsSlice()...)
	b = append(b, dst.AsSlice()...)
	b = append(b, proto, 0)
	b = binary.BigEndian.AppendUint16(b, sport)
	b = binary.BigEndian.AppendUint16(b, dport)
	sum := sha1.Sum(b)
	return "1:" + base64.StdEncoding.EncodeToString(sum[:])
}

func protoNumber(transport string) uint8 {
	switch transport {
	case "tcp":
		return ProtoTCP
	case "udp":
		return ProtoUDP
	case "sctp":
		return ProtoSCTP
	case "icmp":
		return ProtoICMP
	case "icmpv6":
		return ProtoICMPv6
	}
	return 0
}
