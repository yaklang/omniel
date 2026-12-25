package pcapstore

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/pcaputil"
)

// Tuple is a bidirectional IP flow. For ICMP use type and code as the ports.
type Tuple struct {
	SrcIP, DstIP     netip.Addr
	SrcPort, DstPort uint16
	Protocol         uint8
}

// digest is the SHA-1 inside a Community ID; the index keys on it.
type digest = [sha1.Size]byte

// CommunityID returns shark's Community ID v1 with seed zero.
func (t Tuple) CommunityID() string {
	return pcaputil.CommunityID(layers.IPProtocol(t.Protocol), t.SrcIP, t.DstIP, t.SrcPort, t.DstPort)
}

func (t Tuple) id() digest {
	return pcaputil.CommunityIDHash(layers.IPProtocol(t.Protocol), t.SrcIP, t.DstIP, t.SrcPort, t.DstPort)
}

func parseCommunityID(s string) (digest, bool) {
	raw, ok := strings.CutPrefix(s, "1:")
	enc := base64.StdEncoding.Strict()
	var buf [sha1.Size + 1]byte // DecodedLen(EncodedLen(sha1.Size))
	if !ok || len(raw) != enc.EncodedLen(sha1.Size) {
		return digest{}, false
	}
	n, err := enc.Decode(buf[:], []byte(raw))
	return digest(buf[:sha1.Size]), err == nil && n == sha1.Size
}

// network returns the EtherType and bytes of a frame's network layer and its
// outermost VLAN ID, 0 when untagged. The EtherType is 0 when unknown.
func network(link layers.LinkType, d []byte) (typ, vlan uint16, payload []byte) {
	be := binary.BigEndian
	switch link {
	case layers.LinkTypeEthernet:
		if len(d) < 14 {
			return 0, 0, nil
		}
		typ, d = be.Uint16(d[12:]), d[14:]
	case layers.LinkTypeLinuxSLL:
		if len(d) < 16 {
			return 0, 0, nil
		}
		typ, d = be.Uint16(d[14:]), d[16:]
	case layers.LinkTypeLinuxSLL2:
		if len(d) < 20 {
			return 0, 0, nil
		}
		typ, d = be.Uint16(d), d[20:]
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6:
		if len(d) == 0 {
			return 0, 0, nil
		}
		switch d[0] >> 4 {
		case 4:
			typ = 0x800
		case 6:
			typ = 0x86dd
		}
	default:
		return 0, 0, nil
	}
	for outer := true; (typ == 0x8100 || typ == 0x88a8 || typ == 0x9100) && len(d) >= 4; outer = false {
		if outer {
			vlan = be.Uint16(d) & 0xfff
		}
		typ, d = be.Uint16(d[2:]), d[4:]
	}
	return typ, vlan, d
}

// Only the outer IP flow is indexed. Frames without a complete flow key
// (including non-initial fragments) are still retained verbatim.
func packetID(link layers.LinkType, d []byte) (digest, bool) {
	be := binary.BigEndian
	typ, _, d := network(link, d)
	var t Tuple
	switch typ {
	case 0x800:
		if len(d) < 20 || d[0]>>4 != 4 || be.Uint16(d[6:])&0x1fff != 0 {
			return digest{}, false
		}
		n := int(d[0]&15) * 4
		d = d[:min(len(d), int(be.Uint16(d[2:])))]
		if n < 20 || n > len(d) {
			return digest{}, false
		}
		t.SrcIP = netip.AddrFrom4([4]byte(d[12:]))
		t.DstIP = netip.AddrFrom4([4]byte(d[16:]))
		t.Protocol, d = d[9], d[n:]
	case 0x86dd:
		if len(d) < 40 || d[0]>>4 != 6 {
			return digest{}, false
		}
		t.SrcIP = netip.AddrFrom16([16]byte(d[8:]))
		t.DstIP = netip.AddrFrom16([16]byte(d[24:]))
		if size := int(be.Uint16(d[4:])); size != 0 {
			d = d[:min(len(d), 40+size)]
		}
		var ok bool
		t.Protocol, d, ok = ipv6Transport(d[6], d[40:])
		if !ok {
			return digest{}, false
		}
	default:
		return digest{}, false
	}
	switch t.Protocol {
	case 6, 17, 132:
		if len(d) < 4 {
			return digest{}, false
		}
		t.SrcPort, t.DstPort = be.Uint16(d), be.Uint16(d[2:])
	case 1, 58:
		if len(d) < 2 {
			return digest{}, false
		}
		t.SrcPort, t.DstPort = uint16(d[0]), uint16(d[1])
	}
	return t.id(), true
}

func ipv6Transport(proto byte, d []byte) (byte, []byte, bool) {
	for {
		var n int
		switch proto {
		case 0, 43, 60:
			if len(d) < 2 {
				return 0, nil, false
			}
			n = 8 * (int(d[1]) + 1)
		case 44:
			if len(d) < 8 || binary.BigEndian.Uint16(d[2:])&0xfff8 != 0 {
				return 0, nil, false
			}
			n = 8
		default:
			return proto, d, true
		}
		if n > len(d) {
			return 0, nil, false
		}
		proto, d = d[0], d[n:]
	}
}
