package detect

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
)

var transportNumbers = map[string]uint8{"tcp": 6, "udp": 17, "sctp": 132}

// communityID returns the Community ID v1 (seed 0) of a port-based flow, or
// "" when the transport has no ports.
func communityID(transport string, src, dst netip.AddrPort) string {
	proto, ok := transportNumbers[transport]
	if !ok || !src.IsValid() || !dst.IsValid() {
		return ""
	}
	a, b := src.Addr().Unmap(), dst.Addr().Unmap()
	p, q := src.Port(), dst.Port()
	if b.Less(a) || (a == b && q < p) {
		a, b, p, q = b, a, q, p
	}
	key := make([]byte, 0, 40)
	key = append(key, 0, 0)
	key = append(key, a.AsSlice()...)
	key = append(key, b.AsSlice()...)
	key = append(key, proto, 0)
	key = binary.BigEndian.AppendUint16(key, p)
	key = binary.BigEndian.AppendUint16(key, q)
	sum := sha1.Sum(key)
	return "1:" + base64.StdEncoding.EncodeToString(sum[:])
}
