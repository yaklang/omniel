package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/omniel/internal/pcapstore"
)

// SyntheticPCAPExporter is a stand-in PCAPExporter used in standalone mock/demo
// mode when no real *pcapstore.Store is attached. It looks up flow metadata from
// Store when available and writes a standards-compliant nanosecond libpcap stream.
type SyntheticPCAPExporter struct {
	Store Store
}

// Export writes a valid nanosecond libpcap matching q to dst.
func (r *SyntheticPCAPExporter) Export(ctx context.Context, dst io.Writer, q pcapstore.Query) error {
	if q.EndNs != 0 && q.EndNs < q.StartNs {
		return pcapstore.ErrInvalidQuery
	}
	if q.CommunityID != "" && q.Tuple != nil {
		return pcapstore.ErrInvalidQuery
	}
	if q.CommunityID == "" && q.Tuple == nil {
		return pcapstore.ErrInvalidQuery
	}

	var flow Flow
	if q.Tuple != nil {
		if !q.Tuple.SrcIP.IsValid() || !q.Tuple.DstIP.IsValid() || q.Tuple.SrcIP.BitLen() != q.Tuple.DstIP.BitLen() {
			return pcapstore.ErrInvalidQuery
		}
		flow = Flow{
			CommunityID: q.Tuple.CommunityID(),
			Transport:   protoNumToTransport(q.Tuple.Protocol),
			SrcIP:       q.Tuple.SrcIP.String(),
			DstIP:       q.Tuple.DstIP.String(),
			SrcPort:     q.Tuple.SrcPort,
			DstPort:     q.Tuple.DstPort,
			FirstSeenNs: q.StartNs,
			LastSeenNs:  q.EndNs,
		}
	} else {
		flow = Flow{
			CommunityID: q.CommunityID,
			FirstSeenNs: q.StartNs,
			LastSeenNs:  q.EndNs,
		}
		if r.Store != nil {
			detail, err := r.Store.GetFlow(ctx, q.CommunityID)
			if err != nil {
				return err
			}
			flow = detail.Flow
		}
	}

	if flow.SrcIP == "" {
		flow.SrcIP = "10.1.1.36"
	}
	if flow.DstIP == "" {
		flow.DstIP = "93.184.216.34"
	}
	if flow.Transport == "" {
		flow.Transport = "tcp"
	}
	if flow.SrcPort == 0 && (flow.Transport == "tcp" || flow.Transport == "udp") {
		flow.SrcPort = 51234
	}
	if flow.DstPort == 0 && (flow.Transport == "tcp" || flow.Transport == "udp") {
		flow.DstPort = 443
	}
	if flow.FirstSeenNs == 0 {
		flow.FirstSeenNs = time.Now().UTC().Add(-2 * time.Second).UnixNano()
	}

	frames, err := buildSyntheticFrames(flow)
	if err != nil {
		return err
	}

	pw := pcapgo.NewWriterNanos(dst)
	if err := pw.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return err
	}
	for _, fr := range frames {
		if err := ctx.Err(); err != nil {
			return err
		}
		ci := gopacket.CaptureInfo{
			Timestamp:     time.Unix(0, fr.tsNs).UTC(),
			CaptureLength: len(fr.data),
			Length:        len(fr.data),
		}
		if err := pw.WritePacket(ci, fr.data); err != nil {
			return err
		}
	}
	return nil
}

func protoNumToTransport(n uint8) string {
	switch n {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	default:
		return "tcp"
	}
}

type synthFrame struct {
	tsNs int64
	data []byte
}

func buildSyntheticFrames(flow Flow) ([]synthFrame, error) {
	srcIP := net.ParseIP(flow.SrcIP)
	dstIP := net.ParseIP(flow.DstIP)
	if srcIP == nil || dstIP == nil {
		return nil, fmt.Errorf("%w: invalid IP address", ErrInvalidQuery)
	}
	isV4 := srcIP.To4() != nil && dstIP.To4() != nil
	if isV4 {
		srcIP = srcIP.To4()
		dstIP = dstIP.To4()
	}

	srcMAC := net.HardwareAddr{0x02, 0x00, 0x0a, 0x01, 0x01, 0x10}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x0a, 0x01, 0x01, 0x20}

	baseTs := flow.FirstSeenNs
	stepNs := int64(12 * time.Millisecond)

	reqPayload := []byte(fmt.Sprintf("GET /?cid=%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: omniel-synth/1.0\r\n\r\n", flow.CommunityID, flow.DstIP))
	respPayload := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")

	switch strings.ToLower(flow.Transport) {
	case "udp":
		f1, err := serializeUDPFrame(srcMAC, dstMAC, srcIP, dstIP, isV4, flow.SrcPort, flow.DstPort, reqPayload)
		if err != nil {
			return nil, err
		}
		f2, err := serializeUDPFrame(dstMAC, srcMAC, dstIP, srcIP, isV4, flow.DstPort, flow.SrcPort, respPayload)
		if err != nil {
			return nil, err
		}
		return []synthFrame{
			{tsNs: baseTs, data: f1},
			{tsNs: baseTs + stepNs, data: f2},
		}, nil

	case "icmp":
		f1, err := serializeICMPv4Frame(srcMAC, dstMAC, srcIP, dstIP, layers.ICMPv4TypeEchoRequest, 1, []byte("omniel-echo"))
		if err != nil {
			return nil, err
		}
		f2, err := serializeICMPv4Frame(dstMAC, srcMAC, dstIP, srcIP, layers.ICMPv4TypeEchoReply, 1, []byte("omniel-echo"))
		if err != nil {
			return nil, err
		}
		return []synthFrame{
			{tsNs: baseTs, data: f1},
			{tsNs: baseTs + stepNs, data: f2},
		}, nil

	default:
		type tcpSpec struct {
			c2s     bool
			seq     uint32
			ack     uint32
			syn     bool
			ackFlag bool
			psh     bool
			fin     bool
			payload []byte
		}
		specs := []tcpSpec{
			{c2s: true, seq: 1000, syn: true},
			{c2s: false, seq: 5000, ack: 1001, syn: true, ackFlag: true},
			{c2s: true, seq: 1001, ack: 5001, ackFlag: true},
			{c2s: true, seq: 1001, ack: 5001, ackFlag: true, psh: true, payload: reqPayload},
			{c2s: false, seq: 5001, ack: 1001 + uint32(len(reqPayload)), ackFlag: true, psh: true, payload: respPayload},
			{c2s: true, seq: 1001 + uint32(len(reqPayload)), ack: 5001 + uint32(len(respPayload)), ackFlag: true, fin: true},
		}
		out := make([]synthFrame, 0, len(specs))
		for i, sp := range specs {
			sMAC, dMAC, sIP, dIP, sPort, dPort := srcMAC, dstMAC, srcIP, dstIP, flow.SrcPort, flow.DstPort
			if !sp.c2s {
				sMAC, dMAC, sIP, dIP, sPort, dPort = dstMAC, srcMAC, dstIP, srcIP, flow.DstPort, flow.SrcPort
			}
			raw, err := serializeTCPFrame(sMAC, dMAC, sIP, dIP, isV4, sPort, dPort, sp.seq, sp.ack, sp.syn, sp.ackFlag, sp.psh, sp.fin, sp.payload)
			if err != nil {
				return nil, err
			}
			out = append(out, synthFrame{tsNs: baseTs + int64(i)*stepNs, data: raw})
		}
		return out, nil
	}
}

func serializeTCPFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, isV4 bool, srcPort, dstPort uint16, seq, ack uint32, syn, ackFlag, psh, fin bool, payload []byte) ([]byte, error) {
	ethType := layers.EthernetTypeIPv6
	if isV4 {
		ethType = layers.EthernetTypeIPv4
	}
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: ethType}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
		Ack:     ack,
		SYN:     syn,
		ACK:     ackFlag,
		PSH:     psh,
		FIN:     fin,
		Window:  65535,
	}

	var netLayer gopacket.SerializableLayer
	if isV4 {
		ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
		_ = tcp.SetNetworkLayerForChecksum(ip4)
		netLayer = ip4
	} else {
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
		_ = tcp.SetNetworkLayerForChecksum(ip6)
		netLayer = ip6
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	var err error
	if len(payload) > 0 {
		err = gopacket.SerializeLayers(buf, opts, eth, netLayer, tcp, gopacket.Payload(payload))
	} else {
		err = gopacket.SerializeLayers(buf, opts, eth, netLayer, tcp)
	}
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func serializeUDPFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, isV4 bool, srcPort, dstPort uint16, payload []byte) ([]byte, error) {
	ethType := layers.EthernetTypeIPv6
	if isV4 {
		ethType = layers.EthernetTypeIPv4
	}
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: ethType}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: layers.UDPPort(dstPort),
	}
	var netLayer gopacket.SerializableLayer
	if isV4 {
		ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: srcIP, DstIP: dstIP}
		_ = udp.SetNetworkLayerForChecksum(ip4)
		netLayer = ip4
	} else {
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: srcIP, DstIP: dstIP}
		_ = udp.SetNetworkLayerForChecksum(ip6)
		netLayer = ip6
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, netLayer, udp, gopacket.Payload(payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func serializeICMPv4Frame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, icmpType uint8, seq uint16, payload []byte) ([]byte, error) {
	if srcIP.To4() == nil || dstIP.To4() == nil {
		srcIP = net.IPv4(10, 1, 1, 36)
		dstIP = net.IPv4(10, 1, 1, 1)
	}
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
	ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: srcIP.To4(), DstIP: dstIP.To4()}
	icmp := &layers.ICMPv4{
		TypeCode: layers.CreateICMPv4TypeCode(icmpType, 0),
		Id:       0x1337,
		Seq:      seq,
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip4, icmp, gopacket.Payload(payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
