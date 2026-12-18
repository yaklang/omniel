package api

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"strings"

	"github.com/yaklang/omniel/internal/pipeline"
)

// Severity levels ordered from most to least severe.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// Flow is the JSON representation of a network session aligned with
// pipeline.FlowRecord. All timestamps are Unix nanoseconds in UTC.
type Flow struct {
	CommunityID         string `json:"community_id"`
	Transport           string `json:"transport"`
	SrcIP               string `json:"src_ip"`
	DstIP               string `json:"dst_ip"`
	SrcPort             uint16 `json:"src_port"`
	DstPort             uint16 `json:"dst_port"`
	VLAN                uint16 `json:"vlan,omitempty"`
	FirstSeenNs         int64  `json:"first_seen_ns"`
	LastSeenNs          int64  `json:"last_seen_ns"`
	DurationNs          int64  `json:"duration_ns"`
	PacketsC2S          uint64 `json:"packets_c2s"`
	PacketsS2C          uint64 `json:"packets_s2c"`
	TotalPackets        uint64 `json:"total_packets"`
	BytesC2S            uint64 `json:"bytes_c2s"`
	BytesS2C            uint64 `json:"bytes_s2c"`
	TotalBytes          uint64 `json:"total_bytes"`
	TCPFlagsC2S         uint8  `json:"tcp_flags_c2s,omitempty"`
	TCPFlagsS2C         uint8  `json:"tcp_flags_s2c,omitempty"`
	CloseReason         string `json:"close_reason,omitempty"`
	ApplicationProtocol string `json:"application_protocol"`
	AlertCount          int    `json:"alert_count"`
}

// FromPipelineFlow converts a pipeline.FlowRecord into an API Flow.
func FromPipelineFlow(r *pipeline.FlowRecord) Flow {
	if r == nil {
		return Flow{}
	}
	dur := r.LastSeenNs - r.FirstSeenNs
	if dur < 0 {
		dur = 0
	}
	return Flow{
		CommunityID:         r.CommunityID,
		Transport:           r.Transport,
		SrcIP:               r.SrcIP,
		DstIP:               r.DstIP,
		SrcPort:             r.SrcPort,
		DstPort:             r.DstPort,
		VLAN:                r.VLAN,
		FirstSeenNs:         r.FirstSeenNs,
		LastSeenNs:          r.LastSeenNs,
		DurationNs:          dur,
		PacketsC2S:          r.Packets[0],
		PacketsS2C:          r.Packets[1],
		TotalPackets:        r.Packets[0] + r.Packets[1],
		BytesC2S:            r.Bytes[0],
		BytesS2C:            r.Bytes[1],
		TotalBytes:          r.Bytes[0] + r.Bytes[1],
		TCPFlagsC2S:         r.TCPFlags[0],
		TCPFlagsS2C:         r.TCPFlags[1],
		CloseReason:         r.CloseReason,
		ApplicationProtocol: r.ApplicationProtocol,
	}
}

// ProtocolLog represents a single decoded application-layer event from shark.
// Fields holds the protocol field tree emitted by shark.
type ProtocolLog struct {
	ID          string         `json:"id"`
	TimestampNs int64          `json:"ts_ns"`
	CommunityID string         `json:"community_id"`
	Protocol    string         `json:"protocol"`
	Transport   string         `json:"transport"`
	SrcIP       string         `json:"src_ip"`
	SrcPort     uint16         `json:"src_port"`
	DstIP       string         `json:"dst_ip"`
	DstPort     uint16         `json:"dst_port"`
	Summary     string         `json:"summary"`
	Fields      map[string]any `json:"fields"`
}

// Alert represents a threat detection emitted by Suricata or metadata rules.
type Alert struct {
	ID          string         `json:"id"`
	TimestampNs int64          `json:"ts_ns"`
	CommunityID string         `json:"community_id"`
	Severity    string         `json:"severity"`
	SeverityNum int            `json:"severity_num"`
	SignatureID uint64         `json:"signature_id"`
	Signature   string         `json:"signature"`
	Category    string         `json:"category"`
	Source      string         `json:"source"` // "suricata" or "rule"
	SrcIP       string         `json:"src_ip"`
	SrcPort     uint16         `json:"src_port"`
	DstIP       string         `json:"dst_ip"`
	DstPort     uint16         `json:"dst_port"`
	Transport   string         `json:"transport"`
	Protocol    string         `json:"protocol"`
	Action      string         `json:"action,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// FlowDetail joins a session summary with its protocol logs and alerts.
type FlowDetail struct {
	Flow      Flow          `json:"flow"`
	Protocols []ProtocolLog `json:"protocols"`
	Alerts    []Alert       `json:"alerts"`
}

// LiveMetrics captures current capture/pipeline throughput and health counters.
type LiveMetrics struct {
	BPS              float64        `json:"bps"`
	PPS              float64        `json:"pps"`
	ActiveFlows      uint64         `json:"active_flows"`
	TotalFlows       uint64         `json:"total_flows"`
	DroppedPackets   uint64         `json:"dropped_packets"`
	DropRate         float64        `json:"drop_rate"`
	CaptureCores     int            `json:"capture_cores"`
	AlertsTotal      int            `json:"alerts_total"`
	AlertsBySeverity map[string]int `json:"alerts_by_severity"`
}

// TimelinePoint is a single bucket in the overview traffic time series.
type TimelinePoint struct {
	TimestampNs    int64   `json:"ts_ns"`
	BPS            float64 `json:"bps"`
	PPS            float64 `json:"pps"`
	DroppedPackets uint64  `json:"dropped_packets"`
}

// ProtocolStat summarizes traffic volume for one application protocol.
type ProtocolStat struct {
	Protocol string `json:"protocol"`
	Flows    uint64 `json:"flows"`
	Bytes    uint64 `json:"bytes"`
	Packets  uint64 `json:"packets"`
}

// Overview is the payload returned by GET /api/v1/overview.
type Overview struct {
	Window        string          `json:"window"`
	GeneratedAtNs int64           `json:"generated_at_ns"`
	Metrics       LiveMetrics     `json:"metrics"`
	Timeline      []TimelinePoint `json:"timeline"`
	Protocols     []ProtocolStat  `json:"protocols"`
	RecentAlerts  []Alert         `json:"recent_alerts"`
	TopFlows      []Flow          `json:"top_flows"`
}

// FlowFilter defines query parameters for session retrieval.
type FlowFilter struct {
	StartNs     int64
	EndNs       int64
	IP          string
	SrcIP       string
	DstIP       string
	Port        uint16
	SrcPort     uint16
	DstPort     uint16
	Protocol    string
	Transport   string
	CommunityID string
	Query       string
	SortBy      string // "last_seen", "first_seen", "bytes", "packets"
	SortOrder   string // "desc", "asc"
	Page        int
	PageSize    int
}

// ProtocolFilter defines query parameters for protocol log search.
type ProtocolFilter struct {
	StartNs     int64
	EndNs       int64
	Protocol    string
	CommunityID string
	IP          string
	Query       string
	Page        int
	PageSize    int
}

// AlertFilter defines query parameters for alert listing.
type AlertFilter struct {
	StartNs     int64
	EndNs       int64
	Severity    string
	CommunityID string
	IP          string
	Source      string
	Category    string
	Query       string
	Page        int
	PageSize    int
}

// PageResult wraps paginated query output.
type PageResult[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

// AlertPageResult adds severity bucket counts to a paginated alert list.
type AlertPageResult struct {
	PageResult[Alert]
	SeverityCounts map[string]int `json:"severity_counts"`
}

// CommunityIDv1 computes a standard Corelight Community ID v1 hash (seed=0)
// for a 5-tuple. Returns empty string if either IP cannot be parsed.
func CommunityIDv1(transport, srcIP, dstIP string, srcPort, dstPort uint16) string {
	a, err1 := netip.ParseAddr(srcIP)
	b, err2 := netip.ParseAddr(dstIP)
	if err1 != nil || err2 != nil {
		return ""
	}
	a = a.Unmap()
	b = b.Unmap()

	protoNum := transportNumber(transport)
	// Canonical ordering: smaller (ip, port) first.
	if a.Compare(b) > 0 || (a == b && srcPort > dstPort) {
		a, b = b, a
		srcPort, dstPort = dstPort, srcPort
	}

	h := sha1.New()
	var buf [2]byte
	// Seed = 0 (2 bytes, big-endian)
	h.Write(buf[:])
	h.Write(a.AsSlice())
	h.Write(b.AsSlice())
	// Protocol byte + 1-byte padding
	h.Write([]byte{protoNum, 0})
	if protoNum == 6 || protoNum == 17 || protoNum == 132 {
		binary.BigEndian.PutUint16(buf[:], srcPort)
		h.Write(buf[:])
		binary.BigEndian.PutUint16(buf[:], dstPort)
		h.Write(buf[:])
	}
	return "1:" + base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func transportNumber(t string) byte {
	switch strings.ToLower(t) {
	case "tcp":
		return 6
	case "udp":
		return 17
	case "icmp":
		return 1
	case "icmpv6":
		return 58
	case "sctp":
		return 132
	default:
		return 0
	}
}

func severityToNum(s string) int {
	switch strings.ToLower(s) {
	case SeverityCritical, "1":
		return 1
	case SeverityHigh, "2":
		return 2
	case SeverityMedium, "3":
		return 3
	case SeverityLow, "4":
		return 4
	default:
		return 4
	}
}

func numToSeverity(n int) string {
	switch n {
	case 1:
		return SeverityCritical
	case 2:
		return SeverityHigh
	case 3:
		return SeverityMedium
	default:
		return SeverityLow
	}
}
