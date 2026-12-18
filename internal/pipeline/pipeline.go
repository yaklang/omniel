// Package pipeline defines the boundaries between capture, storage,
// metadata sinks and detection. Each worker core owns one shark analyzer
// and calls these sinks serially; sinks must not retain raw slices after
// returning.
package pipeline

import (
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

// PacketSink receives every captured frame for full-packet retention.
type PacketSink interface {
	WritePacket(core int, ci gopacket.CaptureInfo, link layers.LinkType, data []byte) error
	Close() error
}

// EventSink receives decoded protocol events and closed-flow records.
type EventSink interface {
	WriteEvent(core int, e *shark.Event) error
	WriteFlow(core int, f *FlowRecord) error
	Close() error
}

// FlowRecord is the per-connection summary emitted when a flow closes.
// CommunityID (Community ID v1) joins flows, protocol logs, PCAP retrieval
// and Suricata alerts.
type FlowRecord struct {
	CommunityID         string
	Transport           string // "tcp", "udp", "icmp", ...
	SrcIP, DstIP        string
	SrcPort, DstPort    uint16
	VLAN                uint16
	FirstSeenNs         int64
	LastSeenNs          int64
	Packets             [2]uint64 // index 0: client->server, 1: server->client
	Bytes               [2]uint64
	TCPFlags            [2]uint8
	CloseReason         string
	ApplicationProtocol string
}

// IPProtocol maps a transport name as used in FlowRecord.Transport and
// shark events to its IP protocol number, 0 when unknown.
func IPProtocol(transport string) layers.IPProtocol {
	switch strings.ToLower(transport) {
	case "tcp":
		return layers.IPProtocolTCP
	case "udp":
		return layers.IPProtocolUDP
	case "sctp":
		return layers.IPProtocolSCTP
	case "icmp":
		return layers.IPProtocolICMPv4
	case "icmp6", "icmpv6":
		return layers.IPProtocolICMPv6
	}
	return 0
}

// CommunityID returns shark's Community ID v1 of a flow named by transport,
// or "" when the transport is unknown or an address is invalid. For ICMP
// pass the type as sport and the code as dport.
func CommunityID(transport string, src, dst netip.Addr, sport, dport uint16) string {
	proto := IPProtocol(transport)
	if proto == 0 || !src.IsValid() || !dst.IsValid() {
		return ""
	}
	return pcaputil.CommunityID(proto, src.Unmap(), dst.Unmap(), sport, dport)
}
