// Package pipeline defines the boundaries between capture, storage,
// metadata sinks and detection. Each worker core owns one shark analyzer
// and calls these sinks serially; sinks must not retain raw slices after
// returning.
package pipeline

import (
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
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
