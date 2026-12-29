// Package detect turns Suricata eve.json output and shark metadata into
// alert records. Suricata alerts and anomalies arrive through EveReader;
// metadata rules run inside the capture pipeline through Engine.
package detect

import "context"

// Severity follows the Suricata convention: lower is more severe.
const (
	SeverityHigh   uint8 = 1
	SeverityMedium uint8 = 2
	SeverityLow    uint8 = 3
)

// Alert sources.
const (
	SourceSuricata = "suricata"
	SourceRule     = "rule"
	SourceIntel    = "intel" // threat intelligence, see internal/intel
)

// Alert types. Metadata rules always produce TypeAlert.
const (
	TypeAlert   = "alert"
	TypeAnomaly = "anomaly"
)

// Alert is one normalized detection. CommunityID joins it with flows,
// protocol logs and stored packets.
type Alert struct {
	TsNs        int64  `json:"ts_ns"` // Unix nanoseconds, UTC
	CommunityID string `json:"community_id"`
	Source      string `json:"source"`
	Type        string `json:"type"`
	SignatureID uint64 `json:"signature_id"` // Suricata sid, or a built-in rule ID; 0 for anomalies
	Signature   string `json:"signature"`
	Category    string `json:"category"`
	Severity    uint8  `json:"severity"`
	Transport   string `json:"transport"` // "tcp", "udp", "icmp", ...
	SrcIP       string `json:"src_ip"`
	SrcPort     uint16 `json:"src_port"`
	DstIP       string `json:"dst_ip"`
	DstPort     uint16 `json:"dst_port"`
	AppProto    string `json:"app_proto,omitempty"`
	Action      string `json:"action,omitempty"` // Suricata alert action
	Detail      string `json:"detail,omitempty"` // rule evidence or anomaly layer and code
	// XFF is the last X-Forwarded-For address of the HTTP request,
	// empty when it has none. A reverse proxy writes its client there; a
	// client that is not behind a proxy can write anything.
	XFF string `json:"forwarded_for,omitempty"`
	// Encapsulation is that of the event or flow (see package pipeline),
	// empty when not known. Notifications do not carry it.
	Encapsulation string `json:"-"`
}

// AlertSink stores alerts. It is called from capture cores and the eve
// reader concurrently and owns the alert after WriteAlert returns.
type AlertSink interface {
	WriteAlert(a *Alert) error
}

// BatchSink is an AlertSink that confirms storage. EveReader prefers it.
type BatchSink interface {
	AlertSink
	// WriteAlerts returns nil once every alert is stored. Repeating a call
	// with the same token and alerts, after an error or a restart, stores
	// them once. It is called serially and keeps none of the alerts.
	WriteAlerts(ctx context.Context, token string, alerts []*Alert) error
}
