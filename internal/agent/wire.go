// Package agent connects an omniel probe to omniel-manager: it enrolls with
// a pre-shared token and a pinned manager CA, then talks mTLS with the
// certificate the manager signed. It sends heartbeats, pulls the managed
// configuration and answers PCAP retrieval tasks over a long poll, so the
// probe needs no inbound port.
//
// The wire types here are shared with internal/manager.
package agent

import (
	"time"

	"github.com/yaklang/omniel/internal/pcapstore"
)

// Paths of the manager's probe endpoint. Everything but PathEnroll requires
// the probe's client certificate.
const (
	PathEnroll     = "/agent/v1/enroll"
	PathRenew      = "/agent/v1/renew"
	PathIndicators = "/agent/v1/indicators"
	PathHeartbeat  = "/agent/v1/heartbeat"
	PathConfig     = "/agent/v1/config"
	PathTasks      = "/agent/v1/tasks" // GET long-polls a task, POST PathTasks/{id} streams its result
)

// HeaderError carries a failed task's error class on the result upload;
// the body is then the message instead of PCAP bytes.
const HeaderError = "X-Omniel-Error"

// Task error classes, mapped back onto pcapstore errors by the manager.
const (
	ErrClassInvalid = "invalid"
	ErrClassEvicted = "evicted"
	ErrClassMixed   = "mixed-links"
	ErrClassOther   = "error"
)

type EnrollRequest struct {
	Token string `json:"token"`
	Name  string `json:"name"`
	CSR   []byte `json:"csr"` // DER PKCS#10, CN must equal Name
}

// CertResponse answers enroll and renew with the signed client certificate.
type CertResponse struct {
	Cert []byte `json:"cert"` // DER
}

type RenewRequest struct {
	CSR []byte `json:"csr"`
}

// Heartbeat is the probe's periodic status report.
type Heartbeat struct {
	Version    string           `json:"version"` // omniel build
	Hostname   string           `json:"hostname"`
	StartedAt  time.Time        `json:"started_at"`
	Interface  string           `json:"interface"`
	PPS        float64          `json:"pps"`
	BPS        float64          `json:"bps"`
	DropRate   float64          `json:"drop_rate"`
	Cores      []CoreStats      `json:"cores"`
	Disk       Disk             `json:"disk"`
	ClickHouse ClickHouseStatus `json:"clickhouse"`
	Config     ConfigStatus     `json:"config"`

	// Nil without an EVE reader, zero before it catches up.
	AlertsUntil *time.Time `json:"alerts_until,omitempty"`
}

// CoreStats are one capture core's totals and rates since the previous heartbeat.
type CoreStats struct {
	Core       int     `json:"core"`
	Packets    uint64  `json:"packets"`
	Bytes      uint64  `json:"bytes"`
	Drops      uint64  `json:"drops"`
	Events     uint64  `json:"events"`
	Flows      uint64  `json:"flows"`
	Active     uint64  `json:"active"` // flows still open (a gauge)
	FeedErrors uint64  `json:"feed_errors"`
	SinkErrors uint64  `json:"sink_errors"`
	PPS        float64 `json:"pps"`
	Load       float64 `json:"load"` // busy fraction of the core, 0..1
}

// Disk describes the PCAP retention volume.
type Disk struct {
	Path       string `json:"path"`
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	MaxBytes   int64  `json:"max_bytes"` // pcap.max_size
}

// ClickHouseStatus reports the log writer.
type ClickHouseStatus struct {
	Database    string `json:"database"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	Rows        uint64 `json:"rows"`
	DroppedRows uint64 `json:"dropped_rows"`
	FailedRows  uint64 `json:"failed_rows"`
}

// ConfigStatus reports the managed configuration in effect. Version is the
// last version applied; PendingRestart lists keys of it that only take
// effect after a restart; Error describes the last rejected version.
type ConfigStatus struct {
	Version        uint64   `json:"version"`
	PendingRestart []string `json:"pending_restart,omitempty"`
	Error          string   `json:"error,omitempty"`
}

type HeartbeatResponse struct {
	Indicators    *string `json:"indicators,omitempty"`
	ConfigVersion uint64  `json:"config_version"`
}

// ManagedConfig is the probe's effective managed configuration: a YAML
// document in omniel.yaml syntax laid over the local file.
type ManagedConfig struct {
	Version uint64 `json:"version"`
	YAML    string `json:"yaml"`
}

// Task is a PCAP retrieval the manager proxies to the probe.
type Task struct {
	ID   string          `json:"id"`
	PCAP pcapstore.Query `json:"pcap"`
}
