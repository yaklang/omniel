package api

import (
	"fmt"
	"strings"

	"github.com/yaklang/omniel/internal/pipeline"
)

// Severity names of detect.Alert severities 1, 2 and 3 or more.
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
)

// Flow is the JSON representation of a network session aligned with
// pipeline.FlowRecord. All timestamps are Unix nanoseconds in UTC.
type Flow struct {
	Probe               string `json:"probe"`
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
	Probe       string         `json:"probe,omitempty"`
	VLAN        *uint16        `json:"vlan,omitempty"` // outermost VLAN ID, 0 when untagged, nil when not known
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

// Alert is a stored detect.Alert. ID is derived from its content.
type Alert struct {
	ID          string  `json:"id"`
	Probe       string  `json:"probe,omitempty"`
	VLAN        *uint16 `json:"vlan,omitempty"` // outermost VLAN ID, 0 when untagged, nil when not known
	TimestampNs int64   `json:"ts_ns"`
	CommunityID string  `json:"community_id"`
	Source      string  `json:"source"` // "suricata", "rule" or "intel"
	Type        string  `json:"type"`   // "alert" or "anomaly"
	SignatureID uint64  `json:"signature_id"`
	Signature   string  `json:"signature"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`     // high, medium, low
	SeverityNum uint8   `json:"severity_num"` // detect.Alert.Severity, 1 is most severe
	Transport   string  `json:"transport"`
	SrcIP       string  `json:"src_ip"`
	SrcPort     uint16  `json:"src_port"`
	DstIP       string  `json:"dst_ip"`
	DstPort     uint16  `json:"dst_port"`
	AppProto    string  `json:"app_proto,omitempty"`
	Action      string  `json:"action,omitempty"`
	Detail      string  `json:"detail,omitempty"`
	XFF         string  `json:"forwarded_for,omitempty"` // detect.Alert.XFF
}

// FlowDetail joins a session summary with its protocol logs and alerts. The
// lists may hold only the latest entries: ProtocolsTotal and Flow.AlertCount
// count all of them.
type FlowDetail struct {
	Flow           Flow          `json:"flow"`
	Protocols      []ProtocolLog `json:"protocols"`
	ProtocolsTotal int           `json:"protocols_total"`
	Alerts         []Alert       `json:"alerts"`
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

// Overview is the payload returned by GET /api/v1/overview. Error is set
// when the stored part could not be queried; live metrics are still filled.
type Overview struct {
	Window        string          `json:"window"`
	GeneratedAtNs int64           `json:"generated_at_ns"`
	Metrics       LiveMetrics     `json:"metrics"`
	Timeline      []TimelinePoint `json:"timeline"`
	Protocols     []ProtocolStat  `json:"protocols"`
	RecentAlerts  []Alert         `json:"recent_alerts"`
	TopFlows      []Flow          `json:"top_flows"`
	Error         string          `json:"error,omitempty"`
}

// FlowFilter defines query parameters for session retrieval.
type FlowFilter struct {
	startedNs   int64 // restrict the overview to flows that started since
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
	probeDB     string  // restrict fleet flow details to one probe
	flowVLAN    *uint16 // restrict flow details to the flow's outermost VLAN
	StartNs     int64
	EndNs       int64
	Protocol    string
	CommunityID string
	IP          string
	Query       string
	Page        int
	PageSize    int
}

// RequestFilter selects the HTTP requests one client made, either directly or
// through one of Proxies, whose X-Forwarded-For names it.
type RequestFilter struct {
	StartNs int64
	EndNs   int64
	Client  string
	Proxies []string
}

// RequestTotals keeps the two ways apart: a plaintext request to a proxy
// appears once on each side of it.
type RequestTotals struct {
	Direct    RequestCount
	Forwarded RequestCount
}

// RequestCount counts requests, distinct paths without query strings,
// distinct hosts and responses by status class.
type RequestCount struct {
	Requests, Paths, Sites             int64
	Status2, Status3, Status4, Status5 int64
	FirstNs, LastNs                    int64
}

// AlertFilter defines query parameters for alert listing.
type AlertFilter struct {
	probeDB     string  // restrict fleet flow details to one probe
	flowVLAN    *uint16 // restrict flow details to the flow's outermost VLAN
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

func severityName(n uint8) string {
	switch n {
	case 0, 1:
		return SeverityHigh
	case 2:
		return SeverityMedium
	}
	return SeverityLow
}

// severityNum is the inverse of severityName, 0 for unknown names.
func severityNum(name string) uint8 {
	switch strings.ToLower(name) {
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	}
	return 0
}

// summaryColumns are the protocol log columns shown as the one-line summary.
var summaryColumns = map[string][]string{
	"http":       {"method", "host", "uri", "status_code"},
	"dns":        {"query", "qtype", "rcode", "answers"},
	"tls":        {"sni", "version", "ja4", "subject"},
	"ssh":        {"client", "server"},
	"smb":        {"command", "resource", "file_name", "status"},
	"kerberos":   {"request", "reply", "client", "service", "error_code"},
	"ntlm":       {"msg_type", "domain", "user", "workstation"},
	"ldap":       {"opcode", "object", "filter", "result_code"},
	"mysql":      {"command", "arg", "error_code", "error_msg"},
	"postgresql": {"message", "user", "database", "query", "command", "error_code"},
	"modbus":     {"func", "address", "quantity", "exception_code"},
	"dnp3":       {"function", "role", "in_reply_to"},
	"s7comm":     {"rosctr", "func", "error_class"},
	"iec104":     {"apci", "type_id", "cot", "common_addr"},
	"quic":       {"sni", "alpn", "ja4"},
	"dhcp":       {"msg_type", "client_mac", "hostname", "requested_ip", "assigned_ip"},
	"mdns":       {"query", "names", "answers"},
	"llmnr":      {"query", "names", "answers"},
	"nbns":       {"query", "names", "answers"},
	"dcerpc":     {"request", "interface", "reply"},
	"arp":        {"operation", "sender_mac"},
}

// summarize joins the non-zero summary columns as key=value.
func summarize(protocol string, fields map[string]any) string {
	if _, ok := summaryColumns[protocol]; !ok {
		s, _ := fields["summary"].(string) // protocol_events
		return s
	}
	var parts []string
	for _, k := range summaryColumns[protocol] {
		v := fields[k]
		if s, ok := v.(string); ok && strings.HasSuffix(k, "_ip") {
			v = hostIP(s)
		}
		if a, ok := v.([]any); v == nil || v == "" || v == "0" || v == 0.0 || ok && len(a) == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%v", k, v))
	}
	return strings.Join(parts, " ")
}
