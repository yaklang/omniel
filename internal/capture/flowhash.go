package capture

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"

	"github.com/gopacket/gopacket/layers"
)

var flowSeed = maphash.MakeSeed()

// FlowHash returns a direction-independent hash of a frame's outer IP
// addresses and TCP/UDP/SCTP ports, so both directions of a flow land on the
// same core. Like the kernel's symmetric fanout hash, fragments hash by
// address only. IPv6 extension headers do not change the hash. Non-IP frames hash to 0. Values are stable within a process.
func FlowHash(data []byte, link layers.LinkType) uint32 {
	ip := NetworkLayer(data, link)
	var src, dst, l4 []byte
	var proto byte
	switch {
	case len(ip) >= 20 && ip[0]>>4 == 4:
		ihl := int(ip[0]&0x0f) * 4
		if ihl < 20 || len(ip) < ihl {
			return 0
		}
		src, dst, proto = ip[12:16], ip[16:20], ip[9]
		if binary.BigEndian.Uint16(ip[6:8])&0x3fff == 0 {
			l4 = ip[ihl:]
		}
	case len(ip) >= 40 && ip[0]>>4 == 6:
		src, dst = ip[8:24], ip[24:40]
		proto, l4 = skipIPv6Extensions(ip[6], ip[40:])
	default:
		return 0
	}
	var sp, dp []byte
	if (proto == 6 || proto == 17 || proto == 132) && len(l4) >= 4 {
		sp, dp = l4[0:2], l4[2:4]
	}
	if c := bytes.Compare(src, dst); c > 0 || c == 0 && bytes.Compare(sp, dp) > 0 {
		src, dst, sp, dp = dst, src, dp, sp
	}
	var buf [37]byte
	k := append(append(append(append(buf[:0], src...), dst...), sp...), dp...)
	return uint32(maphash.Bytes(flowSeed, append(k, proto)))
}

// skipIPv6Extensions returns the protocol and bytes behind the hop-by-hop,
// routing, authentication and destination options headers. It stops at a
// fragment header, whose number then stands for the protocol, and at a
// header that is cut off.
func skipIPv6Extensions(proto byte, b []byte) (byte, []byte) {
	for len(b) >= 8 {
		n := (int(b[1]) + 1) * 8
		switch proto {
		case 0, 43, 60:
		case 51:
			n = (int(b[1]) + 2) * 4
		default:
			return proto, b
		}
		if len(b) < n {
			break
		}
		proto, b = b[0], b[n:]
	}
	return proto, b
}

// NetworkLayer returns the IP header onwards, or nil.
func NetworkLayer(data []byte, link layers.LinkType) []byte {
	switch link {
	case layers.LinkTypeEthernet:
		off := 12
		for len(data) >= off+2 {
			switch binary.BigEndian.Uint16(data[off:]) {
			case 0x8100, 0x88a8, 0x9100:
				off += 4
			case 0x0800, 0x86dd:
				return data[off+2:]
			default:
				return nil
			}
		}
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6:
		return data
	case layers.LinkTypeLinuxSLL:
		if len(data) >= 16 {
			return data[16:]
		}
	case layers.LinkTypeLinuxSLL2:
		if len(data) >= 20 {
			return data[20:]
		}
	}
	return nil
}
