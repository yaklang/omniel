package pcapstore

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net/netip"

	"github.com/gopacket/gopacket/layers"
)

// Tuple is a bidirectional IP flow. For ICMP use type and code as the ports.
type Tuple struct {
	SrcIP, DstIP     netip.Addr
	SrcPort, DstPort uint16
	Protocol         uint8
}

type digest = [sha1.Size]byte

// CommunityID returns a Community ID v1 with seed zero.
func (t Tuple) CommunityID() string {
	id := t.id()
	return "1:" + base64.StdEncoding.EncodeToString(id[:])
}

// https://github.com/corelight/community-id-spec
var icmpPeers = map[uint8]map[uint16]uint16{
	1:  {0: 8, 8: 0, 9: 10, 10: 9, 13: 14, 14: 13, 15: 16, 16: 15, 17: 18, 18: 17},
	58: {128: 129, 129: 128, 130: 131, 131: 130, 133: 134, 134: 133, 135: 136, 136: 135, 139: 140, 140: 139, 144: 145, 145: 144},
}

func (t Tuple) id() digest {
	a, b, p, q := t.SrcIP, t.DstIP, t.SrcPort, t.DstPort
	ordered, ports := true, true
	switch t.Protocol {
	case 1, 58:
		if peer, ok := icmpPeers[t.Protocol][p]; ok {
			q = peer
		} else {
			ordered = false
		}
	case 6, 17, 132:
	default:
		ports = false
	}
	if ordered && (b.Less(a) || (a == b && p > q)) {
		a, b, p, q = b, a, q, p
	}
	var buf [40]byte
	key := append(buf[:2], a.AsSlice()...)
	key = append(key, b.AsSlice()...)
	key = append(key, t.Protocol, 0)
	if ports {
		key = binary.BigEndian.AppendUint16(key, p)
		key = binary.BigEndian.AppendUint16(key, q)
	}
	return sha1.Sum(key)
}

// Only the outer IP flow is indexed. Frames without a complete flow key
// (including non-initial fragments) are still retained verbatim.
func packetID(link layers.LinkType, d []byte) (digest, bool) {
	be := binary.BigEndian
	var typ uint16
	switch link {
	case layers.LinkTypeEthernet:
		if len(d) < 14 {
			return digest{}, false
		}
		typ, d = be.Uint16(d[12:]), d[14:]
	case layers.LinkTypeLinuxSLL:
		if len(d) < 16 {
			return digest{}, false
		}
		typ, d = be.Uint16(d[14:]), d[16:]
	case layers.LinkTypeLinuxSLL2:
		if len(d) < 20 {
			return digest{}, false
		}
		typ, d = be.Uint16(d), d[20:]
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6:
		if len(d) == 0 {
			return digest{}, false
		}
		switch d[0] >> 4 {
		case 4:
			typ = 0x800
		case 6:
			typ = 0x86dd
		}
	default:
		return digest{}, false
	}
	for (typ == 0x8100 || typ == 0x88a8 || typ == 0x9100) && len(d) >= 4 {
		typ, d = be.Uint16(d[2:]), d[4:]
	}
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
