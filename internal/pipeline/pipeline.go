// Package pipeline defines the boundaries between capture, storage,
// metadata sinks and detection. Each worker core owns one shark analyzer
// and calls these sinks serially; sinks must not retain raw slices after
// returning.
package pipeline

import (
	"net/netip"
	"strconv"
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

// TCPFlowClose identifies a closed TCP connection by its full capture domain,
// stream generation and 4-tuple. FlowRecord carries only the outermost VLAN
// and no stream ID, so sinks that track per-connection TCP state across events
// implement TCPFlowCloseSink.
type TCPFlowClose struct {
	Domain       pcaputil.CaptureDomain
	TCPFlowID    uint64
	SrcIP, DstIP netip.Addr
	SrcPort      uint16
	DstPort      uint16
}

// TCPFlowCloseSink is an optional extension of EventSink notified whenever a
// TCP flow closes with its full capture domain and stream generation.
type TCPFlowCloseSink interface {
	CloseTCPFlow(core int, f TCPFlowClose)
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

// Encapsulation is the VLANs and tunnels around e's message, outermost
// first, e.g. "/vlan:10/vxlan:192.0.2.1~192.0.2.2:100", or "/" when there
// are none. Flows with the same Community ID in different encapsulations are
// different connections.
func Encapsulation(e *shark.Event) string {
	if e.Domain.Encapsulation == "" {
		return "/"
	}
	return e.Domain.Encapsulation
}

// VisitDNS runs fn on the DNS message of e. Over TCP, shark keeps the message
// in the session and its field tree holds only the length-prefixed envelope.
// As with VisitFields, the tree is only valid inside fn.
func VisitDNS(e *shark.Event, fn func(f map[string]any)) {
	if m, ok := e.Session["DNS"].(map[string]any); ok {
		fn(m)
		return
	}
	e.VisitFields(func(f map[string]any) error {
		fn(f)
		return nil
	})
}

// Encapsulation is what a flow record tells of its events' encapsulation:
// the outermost VLAN.
func (f *FlowRecord) Encapsulation() string {
	if f.VLAN == 0 {
		return "/"
	}
	return "/vlan:" + strconv.Itoa(int(f.VLAN))
}

// CanonicalTransport normalizes transport aliases and unnamed IP protocol
// numbers to the lowercase name shared across conn, protocol_events and
// flow queries.
func CanonicalTransport(transport string) string {
	switch strings.ToLower(transport) {
	case "icmpv6":
		return "icmp6"
	case "46":
		return "rsvp"
	case "103":
		return "pim"
	case "115":
		return "l2tp"
	default:
		return strings.ToLower(transport)
	}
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
	case "igmp":
		return layers.IPProtocolIGMP
	case "rsvp":
		return 46
	case "ospf":
		return layers.IPProtocolOSPF
	case "pim":
		return 103
	case "vrrp":
		return layers.IPProtocolVRRP
	case "l2tp":
		return 115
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
