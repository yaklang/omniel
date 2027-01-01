package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
)

// MockStore is an in-memory Store populated with realistic enterprise
// full-traffic fixtures for UI development, demos and tests.
type MockStore struct {
	mu        sync.RWMutex
	baseTime  time.Time
	flows     []Flow
	protocols []ProtocolLog
	alerts    []Alert
}

// NewMockStore creates a deterministic MockStore anchored to now.
func NewMockStore(now time.Time) *MockStore {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s := &MockStore{baseTime: now.UTC()}
	s.seed()
	return s
}

// Health always succeeds for MockStore.
func (s *MockStore) Health(_ context.Context) error { return nil }

// QueryFlows filters, sorts and paginates flows.
func (s *MockStore) QueryFlows(_ context.Context, f FlowFilter) (PageResult[Flow], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	page, pageSize := normalizePage(f.Page, f.PageSize)
	matched := make([]Flow, 0, len(s.flows))
	for _, fl := range s.flows {
		if !matchFlow(fl, f) {
			continue
		}
		matched = append(matched, fl)
	}

	sortFlows(matched, f.SortBy, f.SortOrder)
	total := len(matched)
	start, end := sliceBounds(total, page, pageSize)
	items := make([]Flow, end-start)
	copy(items, matched[start:end])

	return PageResult[Flow]{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// GetFlow returns the flow plus all joined protocol logs and alerts.
func (s *MockStore) GetFlow(_ context.Context, communityID string) (*FlowDetail, error) {
	if communityID == "" {
		return nil, ErrInvalidQuery
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var found *Flow
	for i := range s.flows {
		if s.flows[i].CommunityID == communityID {
			fl := s.flows[i]
			found = &fl
			break
		}
	}
	if found == nil {
		return nil, ErrNotFound
	}

	protos := make([]ProtocolLog, 0)
	for _, p := range s.protocols {
		if p.CommunityID == communityID {
			protos = append(protos, p)
		}
	}
	sort.Slice(protos, func(i, j int) bool { return protos[i].TimestampNs < protos[j].TimestampNs })

	alerts := make([]Alert, 0)
	for _, a := range s.alerts {
		if a.CommunityID == communityID {
			alerts = append(alerts, a)
		}
	}
	sort.Slice(alerts, func(i, j int) bool { return alerts[i].TimestampNs > alerts[j].TimestampNs })

	found.AlertCount = len(alerts)
	return &FlowDetail{
		Flow:           *found,
		Protocols:      protos,
		ProtocolsTotal: len(protos),
		Alerts:         alerts,
	}, nil
}

// QueryProtocols searches protocol logs.
func (s *MockStore) QueryProtocols(_ context.Context, f ProtocolFilter) (PageResult[ProtocolLog], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	page, pageSize := normalizePage(f.Page, f.PageSize)
	matched := make([]ProtocolLog, 0, len(s.protocols))
	for _, p := range s.protocols {
		if !matchProtocol(p, f) {
			continue
		}
		matched = append(matched, p)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].TimestampNs > matched[j].TimestampNs })

	total := len(matched)
	start, end := sliceBounds(total, page, pageSize)
	items := make([]ProtocolLog, end-start)
	copy(items, matched[start:end])

	return PageResult[ProtocolLog]{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// QueryRequests is not available on demo data.
func (s *MockStore) QueryRequests(context.Context, RequestFilter) (RequestTotals, error) {
	return RequestTotals{}, errors.New("request totals need ClickHouse")
}

// QueryAlerts searches alerts and computes severity breakdown.
func (s *MockStore) QueryAlerts(_ context.Context, f AlertFilter) (AlertPageResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	page, pageSize := normalizePage(f.Page, f.PageSize)
	// Severity breakdown reflects all filters except Severity itself so UI
	// filter chips always show sibling counts cleanly.
	fNoSev := f
	fNoSev.Severity = ""
	sevCounts := emptySeverityCounts()
	matched := make([]Alert, 0, len(s.alerts))
	for _, a := range s.alerts {
		if matchAlert(a, fNoSev) {
			sevCounts[a.Severity]++
		}
		if matchAlert(a, f) {
			matched = append(matched, a)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].TimestampNs > matched[j].TimestampNs })

	total := len(matched)
	start, end := sliceBounds(total, page, pageSize)
	items := make([]Alert, end-start)
	copy(items, matched[start:end])

	return AlertPageResult{
		PageResult: PageResult[Alert]{
			Items:    items,
			Total:    total,
			Page:     page,
			PageSize: pageSize,
		},
		SeverityCounts: sevCounts,
	}, nil
}

// QueryOverview builds dashboard stats, synthetic live timeline and top breakdowns.
func (s *MockStore) QueryOverview(_ context.Context, window time.Duration) (Overview, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if window <= 0 {
		window = time.Hour
	}
	now := s.baseTime
	startNs := now.Add(-window).UnixNano()

	// Build 36 buckets across the selected window.
	const buckets = 36
	step := window / buckets
	timeline := make([]TimelinePoint, buckets)
	var totalDrops uint64
	var totalPkts float64
	for i := 0; i < buckets; i++ {
		ts := now.Add(-window + time.Duration(i+1)*step)
		phase := float64(i) / 5.5
		// Realistic 1.8 - 4.2 Gbps enterprise trunk waveform with two mild spikes.
		gbps := 2.45 + 0.65*math.Sin(phase) + 0.35*math.Cos(phase*2.3)
		if i == 14 || i == 29 {
			gbps += 1.15
		}
		bps := gbps * 1e9
		pps := bps / (8.0 * 740.0) // ~740B average frame size
		var drops uint64
		if i == 14 {
			drops = 48
		} else if i == 29 {
			drops = 92
		} else if i%11 == 0 {
			drops = 4
		}
		totalDrops += drops
		totalPkts += pps * step.Seconds()
		timeline[i] = TimelinePoint{
			TimestampNs:    ts.UnixNano(),
			BPS:            math.Round(bps),
			PPS:            math.Round(pps),
			DroppedPackets: drops,
		}
	}

	protoMap := map[string]*ProtocolStat{}
	windowFlows := make([]Flow, 0, len(s.flows))
	for _, fl := range s.flows {
		if fl.FirstSeenNs < startNs {
			continue
		}
		windowFlows = append(windowFlows, fl)
		p := protocolLabel(fl)
		st, ok := protoMap[p]
		if !ok {
			st = &ProtocolStat{Protocol: p}
			protoMap[p] = st
		}
		st.Flows++
		st.Bytes += fl.TotalBytes
		st.Packets += fl.TotalPackets
	}

	protocols := make([]ProtocolStat, 0, len(protoMap))
	for _, st := range protoMap {
		protocols = append(protocols, *st)
	}
	sort.Slice(protocols, func(i, j int) bool { return protocols[i].Bytes > protocols[j].Bytes })

	sort.Slice(windowFlows, func(i, j int) bool { return windowFlows[i].TotalBytes > windowFlows[j].TotalBytes })
	topFlows := windowFlows
	if len(topFlows) > 6 {
		topFlows = topFlows[:6]
	}

	sevCounts := emptySeverityCounts()
	recentAlerts := make([]Alert, 0, len(s.alerts))
	for _, a := range s.alerts {
		if a.TimestampNs >= startNs {
			sevCounts[a.Severity]++
			recentAlerts = append(recentAlerts, a)
		}
	}
	sort.Slice(recentAlerts, func(i, j int) bool { return recentAlerts[i].TimestampNs > recentAlerts[j].TimestampNs })
	alertsTotal := len(recentAlerts)
	if len(recentAlerts) > 6 {
		recentAlerts = recentAlerts[:6]
	}

	last := timeline[len(timeline)-1]
	dropRate := 0.0
	if totalPkts > 0 {
		dropRate = float64(totalDrops) / totalPkts
	}

	return Overview{
		Window:        window.String(),
		GeneratedAtNs: now.UnixNano(),
		Metrics: LiveMetrics{
			BPS:              last.BPS,
			PPS:              last.PPS,
			ActiveFlows:      18420,
			TotalFlows:       uint64(len(windowFlows)),
			DroppedPackets:   totalDrops,
			DropRate:         dropRate,
			CaptureCores:     16,
			AlertsTotal:      alertsTotal,
			AlertsBySeverity: sevCounts,
		},
		Timeline:     timeline,
		Protocols:    protocols,
		RecentAlerts: recentAlerts,
		TopFlows:     topFlows,
	}, nil
}

func (s *MockStore) seed() {
	now := s.baseTime

	type flowSeed struct {
		ago      time.Duration
		dur      time.Duration
		proto    string
		trans    string
		srcIP    string
		srcPort  uint16
		dstIP    string
		dstPort  uint16
		vlan     uint16
		pktsC2S  uint64
		pktsS2C  uint64
		bytesC2S uint64
		bytesS2C uint64
		flagsC2S uint8
		flagsS2C uint8
		reason   string
		logs     []ProtocolLog
		alerts   []Alert
	}

	seeds := []flowSeed{
		{
			ago: 2 * time.Minute, dur: 48 * time.Second, proto: "tls", trans: "tcp",
			srcIP: "10.1.12.44", srcPort: 54812, dstIP: "185.220.101.42", dstPort: 443, vlan: 120,
			pktsC2S: 84, pktsS2C: 112, bytesC2S: 19420, bytesS2C: 142890, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "tls", Summary: "TLS 1.3 handshake SNI=cdn-update.sync-metrics.net JA3=72a589da586844d7f0818ce684948eea",
					Fields: map[string]any{
						"version":      "TLS 1.3",
						"cipher_suite": "TLS_AES_256_GCM_SHA384",
						"sni":          "cdn-update.sync-metrics.net",
						"alpn":         []string{"h2", "http/1.1"},
						"ja3": map[string]any{
							"hash":   "72a589da586844d7f0818ce684948eea",
							"string": "771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0",
						},
						"ja3s": "eb1d94daa7e0344597e756a1fb6e7054",
						"certificate": map[string]any{
							"subject":    "CN=cdn-update.sync-metrics.net",
							"issuer":     "CN=R10, O=Let's Encrypt, C=US",
							"serial":     "04:9f:2a:7c:18:d2:4e:a1:00:52:8b:91:c3:77:f0:11",
							"not_before": "2026-12-10T00:00:00Z",
							"not_after":  "2027-03-10T00:00:00Z",
							"san":        []string{"cdn-update.sync-metrics.net", "api.sync-metrics.net"},
						},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 1, SignatureID: 2048912,
					Signature: "ET MALWARE Observed Sliver C2 JA3 Fingerprint (TLS 1.3 Beacon)",
					Category:  "Command and Control", Source: "suricata", Action: "alert",
					Detail: "mitre_tactic=TA0011 mitre_technique=T1071.001 ja3=72a589da586844d7f0818ce684948eea beacon_interval=15.2s",
				},
			},
		},
		{
			ago: 4 * time.Minute, dur: 1900 * time.Millisecond, proto: "http", trans: "tcp",
			srcIP: "203.0.113.77", srcPort: 41022, dstIP: "10.1.1.100", dstPort: 8080, vlan: 10,
			pktsC2S: 16, pktsS2C: 22, bytesC2S: 4820, bytesS2C: 31440, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "http", Summary: "POST /api/v2/auth/login HTTP/1.1 -> 500 Internal Server Error",
					Fields: map[string]any{
						"request": map[string]any{
							"method":       "POST",
							"uri":          "/api/v2/auth/login?redirect=/admin",
							"version":      "HTTP/1.1",
							"host":         "portal.yuzhian.com.cn",
							"user_agent":   "sqlmap/1.8.11#stable (https://sqlmap.org)",
							"content_type": "application/json",
							"headers": map[string]any{
								"Accept":          "*/*",
								"X-Forwarded-For": "203.0.113.77",
								"Content-Length":  "118",
							},
							"body_preview": `{"user":"admin' UNION SELECT NULL,version(),current_user--","pass":"x"}`,
						},
						"response": map[string]any{
							"status_code":    500,
							"status_text":    "Internal Server Error",
							"content_length": 29812,
							"server":         "Caddy",
							"latency_ms":     412,
						},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 1, SignatureID: 2029441,
					Signature: "ET WEB_SPECIFIC_APPS SQL Injection UNION SELECT Attempt in JSON Auth Body",
					Category:  "Web Application Attack", Source: "suricata", Action: "alert",
					Detail: "http_uri=/api/v2/auth/login http_method=POST matched_sql=UNION SELECT NULL,version()",
				},
				{
					SeverityNum: 1, SignatureID: 900104,
					Signature: "Omniel Rule: Automated Scanner User-Agent (sqlmap) Targeting Internal Portal",
					Category:  "Reconnaissance", Source: "rule", Action: "alert",
					Detail: "rule_id=OMN-HTTP-004 user_agent=sqlmap/1.8.11#stable",
				},
			},
		},
		{
			ago: 6 * time.Minute, dur: 9400 * time.Millisecond, proto: "smb2", trans: "tcp",
			srcIP: "10.1.12.44", srcPort: 49720, dstIP: "10.1.1.178", dstPort: 445, vlan: 120,
			pktsC2S: 142, pktsS2C: 138, bytesC2S: 68400, bytesS2C: 24110, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "smb2", Summary: "SMB2 TREE_CONNECT \\\\10.1.1.178\\ADMIN$ + CREATE PSEXESVC.exe",
					Fields: map[string]any{
						"dialect":    "SMB 3.1.1",
						"session_id": "0x0000180000000041",
						"auth": map[string]any{
							"mechanism":   "NTLMSSP",
							"domain":      "ROYALSEC",
							"username":    "svc_deploy",
							"workstation": "WKSTN-FIN-044",
						},
						"operations": []map[string]any{
							{"cmd": "TREE_CONNECT", "path": `\\10.1.1.178\ADMIN$`, "status": "STATUS_SUCCESS"},
							{"cmd": "CREATE", "path": "PSEXESVC.exe", "access_mask": "0x0012019f", "status": "STATUS_SUCCESS"},
							{"cmd": "WRITE", "path": "PSEXESVC.exe", "bytes": 54272},
						},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 1, SignatureID: 2027165,
					Signature: "ET POLICY PsExec Service Binary Written to ADMIN$ Share (Lateral Movement)",
					Category:  "Lateral Movement", Source: "suricata", Action: "alert",
					Detail: "share=ADMIN$ filename=PSEXESVC.exe mitre_technique=T1570",
				},
			},
		},
		{
			ago: 8 * time.Minute, dur: 65 * time.Millisecond, proto: "dns", trans: "udp",
			srcIP: "10.1.12.44", srcPort: 61209, dstIP: "10.1.1.20", dstPort: 53, vlan: 120,
			pktsC2S: 4, pktsS2C: 4, bytesC2S: 892, bytesS2C: 1648, reason: "idle_timeout",
			logs: []ProtocolLog{
				{
					Protocol: "dns", Summary: "TXT a9f4c081e7b2d10984aa11f0c321.exfil.ns-telemetry.org -> NOERROR (2 answers)",
					Fields: map[string]any{
						"transaction_id": 48291,
						"rcode":          "NOERROR",
						"recursion":      true,
						"questions": []map[string]any{
							{"name": "a9f4c081e7b2d10984aa11f0c321.exfil.ns-telemetry.org", "type": "TXT", "class": "IN"},
						},
						"answers": []map[string]any{
							{"name": "a9f4c081e7b2d10984aa11f0c321.exfil.ns-telemetry.org", "type": "TXT", "ttl": 10, "data": "v=1;ack=04;cmd=c2xlZXAgMzA="},
						},
						"metrics": map[string]any{
							"label_entropy": 4.31,
							"query_length":  54,
						},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 1, SignatureID: 900201,
					Signature: "Omniel Rule: High-Entropy DNS TXT Tunneling Suspected",
					Category:  "Exfiltration", Source: "rule", Action: "alert",
					Detail: "qname=a9f4c081e7b2d10984aa11f0c321.exfil.ns-telemetry.org label_entropy=4.31",
				},
			},
		},
		{
			ago: 11 * time.Minute, dur: 14 * time.Second, proto: "ssh", trans: "tcp",
			srcIP: "91.240.118.172", srcPort: 38820, dstIP: "10.1.1.36", dstPort: 22, vlan: 10,
			pktsC2S: 68, pktsS2C: 54, bytesC2S: 11240, bytesS2C: 9840, flagsC2S: 0x1f, flagsS2C: 0x1b, reason: "rst",
			logs: []ProtocolLog{
				{
					Protocol: "ssh", Summary: "SSH-2.0-libssh_0.10.6 -> SSH-2.0-OpenSSH_9.6p1 (auth_failures=14)",
					Fields: map[string]any{
						"client": map[string]any{
							"banner": "SSH-2.0-libssh_0.10.6",
							"hassh":  "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
						},
						"server": map[string]any{
							"banner":  "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
							"hassh_s": "b12d2871a1189eff20364cf5333619ee",
						},
						"kex_algorithm": "curve25519-sha256",
						"cipher":        "chacha20-poly1305@openssh.com",
						"auth_attempts": 14,
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 1, SignatureID: 2001219,
					Signature: "ET SCAN Potential SSH Brute Force Scan (14 Failed Attempts in 14s)",
					Category:  "Attempted Administrator Privilege Gain", Source: "suricata", Action: "alert",
					Detail: "hassh=ec7378c1a92f5a8dde7e8b7a1ddf33d1 attempts=14",
				},
			},
		},
		{
			ago: 14 * time.Minute, dur: 122 * time.Second, proto: "tls", trans: "tcp",
			srcIP: "10.1.1.34", srcPort: 45102, dstIP: "104.18.32.7", dstPort: 443, vlan: 20,
			pktsC2S: 1840, pktsS2C: 3920, bytesC2S: 1420800, bytesS2C: 48920100, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "tls", Summary: "TLS 1.3 handshake SNI=registry-1.docker.io (48.9 MB transfer)",
					Fields: map[string]any{
						"version":      "TLS 1.3",
						"cipher_suite": "TLS_CHACHA20_POLY1305_SHA256",
						"sni":          "registry-1.docker.io",
						"alpn":         []string{"h2"},
						"ja3":          map[string]any{"hash": "473cd7cb9faa642487833865d516e578"},
					},
				},
			},
		},
		{
			ago: 16 * time.Minute, dur: 3800 * time.Millisecond, proto: "mysql", trans: "tcp",
			srcIP: "10.1.1.13", srcPort: 51908, dstIP: "10.1.1.34", dstPort: 3306, vlan: 20,
			pktsC2S: 92, pktsS2C: 118, bytesC2S: 22480, bytesS2C: 618920, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "mysql", Summary: "SELECT id, email, api_token FROM users LIMIT 5000 (rows=4812)",
					Fields: map[string]any{
						"server_version": "8.0.39-0ubuntu0.24.04.2",
						"username":       "app_readonly",
						"database":       "customer_prod",
						"command":        "COM_QUERY",
						"sql":            "SELECT id, email, api_token FROM users LIMIT 5000",
						"rows_returned":  4812,
						"tls_enabled":    false,
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 2, SignatureID: 900310,
					Signature: "Omniel Rule: Cleartext MySQL Query Accessing Sensitive Column (api_token)",
					Category:  "Policy Violation", Source: "rule", Action: "alert",
					Detail: "database=customer_prod table=users column=api_token",
				},
			},
		},
		{
			ago: 19 * time.Minute, dur: 920 * time.Millisecond, proto: "redis", trans: "tcp",
			srcIP: "10.1.12.91", srcPort: 58311, dstIP: "10.1.1.34", dstPort: 6379, vlan: 120,
			pktsC2S: 12, pktsS2C: 11, bytesC2S: 1420, bytesS2C: 3980, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "redis", Summary: "INFO server / CONFIG GET dir / SLAVEOF probe",
					Fields: map[string]any{
						"commands": []map[string]any{
							{"cmd": "INFO", "args": []string{"server"}, "reply_status": "ok"},
							{"cmd": "CONFIG", "args": []string{"GET", "dir"}, "reply_status": "ok"},
							{"cmd": "CONFIG", "args": []string{"GET", "dbfilename"}, "reply_status": "ok"},
						},
						"authenticated": false,
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 1, SignatureID: 2036042,
					Signature: "ET EXPLOIT Unauthenticated Redis CONFIG GET Enumeration",
					Category:  "Attempted Information Leak", Source: "suricata", Action: "alert",
					Detail: "command=CONFIG GET dir",
				},
			},
		},
		{
			ago: 22 * time.Minute, dur: 310 * time.Second, proto: "quic", trans: "udp",
			srcIP: "10.1.1.36", srcPort: 59112, dstIP: "142.250.199.78", dstPort: 443, vlan: 10,
			pktsC2S: 2410, pktsS2C: 4880, bytesC2S: 1890400, bytesS2C: 72410000, reason: "idle_timeout",
			logs: []ProtocolLog{
				{
					Protocol: "quic", Summary: "QUIC v1 (RFC 9000) SNI=storage.googleapis.com ALPN=h3",
					Fields: map[string]any{
						"version":  "0x00000001",
						"sni":      "storage.googleapis.com",
						"alpn":     "h3",
						"dcid_len": 8,
						"scid_len": 8,
						"spin_bit": true,
					},
				},
			},
		},
		{
			ago: 25 * time.Minute, dur: 84 * time.Second, proto: "grpc", trans: "tcp",
			srcIP: "10.1.1.11", srcPort: 43288, dstIP: "10.1.1.10", dstPort: 2379, vlan: 20,
			pktsC2S: 620, pktsS2C: 618, bytesC2S: 412000, bytesS2C: 1290400, flagsC2S: 0x18, flagsS2C: 0x18, reason: "active",
			logs: []ProtocolLog{
				{
					Protocol: "grpc", Summary: "gRPC /etcdserverpb.KV/Range (status=OK, streams=42)",
					Fields: map[string]any{
						"service":      "etcdserverpb.KV",
						"method":       "Range",
						"http2_stream": 85,
						"grpc_status":  0,
						"authority":    "k3s-master-1.internal:2379",
					},
				},
			},
		},
		{
			ago: 28 * time.Minute, dur: 45 * time.Second, proto: "rdp", trans: "tcp",
			srcIP: "10.8.0.2", srcPort: 52104, dstIP: "10.1.1.178", dstPort: 3389, vlan: 10,
			pktsC2S: 890, pktsS2C: 2140, bytesC2S: 284900, bytesS2C: 8420100, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "rdp", Summary: "RDP NLA/CredSSP session cookie=mstshash=lizhen",
					Fields: map[string]any{
						"cookie":            "mstshash=lizhen",
						"requested_proto":   "HYBRID_EX",
						"selected_proto":    "HYBRID",
						"client_build":      "10.0.19045",
						"encryption_method": "TLS 1.2",
					},
				},
			},
		},
		{
			ago: 31 * time.Minute, dur: 410 * time.Millisecond, proto: "http", trans: "tcp",
			srcIP: "10.1.1.200", srcPort: 48210, dstIP: "10.1.1.100", dstPort: 443, vlan: 20,
			pktsC2S: 14, pktsS2C: 18, bytesC2S: 2140, bytesS2C: 18200, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "http", Summary: "GET /metrics HTTP/1.1 -> 200 OK (Prometheus scrape)",
					Fields: map[string]any{
						"request": map[string]any{
							"method":     "GET",
							"uri":        "/metrics",
							"host":       "gateway.internal.yuzhian.com.cn",
							"user_agent": "Prometheus/2.54.1",
						},
						"response": map[string]any{
							"status_code":    200,
							"content_type":   "text/plain; version=0.0.4",
							"content_length": 16492,
						},
					},
				},
			},
		},
		{
			ago: 34 * time.Minute, dur: 22 * time.Millisecond, proto: "dns", trans: "udp",
			srcIP: "10.1.1.31", srcPort: 53912, dstIP: "10.1.1.20", dstPort: 53, vlan: 20,
			pktsC2S: 1, pktsS2C: 1, bytesC2S: 88, bytesS2C: 152, reason: "idle_timeout",
			logs: []ProtocolLog{
				{
					Protocol: "dns", Summary: "A api.github.com -> 140.82.114.6 (TTL 60)",
					Fields: map[string]any{
						"transaction_id": 19204,
						"rcode":          "NOERROR",
						"questions":      []map[string]any{{"name": "api.github.com", "type": "A", "class": "IN"}},
						"answers":        []map[string]any{{"name": "api.github.com", "type": "A", "ttl": 60, "ip": "140.82.114.6"}},
					},
				},
			},
		},
		{
			ago: 38 * time.Minute, dur: 210 * time.Second, proto: "tls", trans: "tcp",
			srcIP: "10.1.1.31", srcPort: 44190, dstIP: "140.82.114.4", dstPort: 443, vlan: 20,
			pktsC2S: 1120, pktsS2C: 2940, bytesC2S: 892000, bytesS2C: 28410000, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "tls", Summary: "TLS 1.3 handshake SNI=github.com (CI artifact fetch)",
					Fields: map[string]any{
						"version":      "TLS 1.3",
						"cipher_suite": "TLS_AES_128_GCM_SHA256",
						"sni":          "github.com",
						"alpn":         []string{"h2"},
					},
				},
			},
		},
		{
			ago: 41 * time.Minute, dur: 18 * time.Second, proto: "http", trans: "tcp",
			srcIP: "10.1.12.63", srcPort: 51120, dstIP: "45.142.212.19", dstPort: 80, vlan: 120,
			pktsC2S: 34, pktsS2C: 48, bytesC2S: 9200, bytesS2C: 194200, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "http", Summary: "GET /stage2/loader.ps1 HTTP/1.1 -> 200 OK (192 KB)",
					Fields: map[string]any{
						"request": map[string]any{
							"method":     "GET",
							"uri":        "/stage2/loader.ps1",
							"host":       "45.142.212.19",
							"user_agent": "Mozilla/5.0 (Windows NT; Windows NT 10.0; zh-CN) WindowsPowerShell/5.1.19041.4894",
						},
						"response": map[string]any{
							"status_code":    200,
							"content_type":   "application/octet-stream",
							"content_length": 192410,
							"sha256":         "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
						},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 1, SignatureID: 2034188,
					Signature: "ET HUNTING PowerShell Downloading .ps1 Script Directly from Raw IP",
					Category:  "Malware Delivery", Source: "suricata", Action: "alert",
					Detail: "uri=/stage2/loader.ps1 dst_ip=45.142.212.19",
				},
			},
		},
		{
			ago: 45 * time.Minute, dur: 320 * time.Millisecond, proto: "icmp", trans: "icmp",
			srcIP: "10.1.1.200", srcPort: 0, dstIP: "10.1.1.1", dstPort: 0, vlan: 10,
			pktsC2S: 4, pktsS2C: 4, bytesC2S: 392, bytesS2C: 392, reason: "idle_timeout",
			logs: []ProtocolLog{
				{
					Protocol: "icmp", Summary: "ICMPv4 Echo Request/Reply seq=1..4 rtt_avg=0.42ms",
					Fields: map[string]any{
						"type":       8,
						"code":       0,
						"identifier": 4912,
						"rtt_avg_ms": 0.42,
					},
				},
			},
		},
		{
			ago: 49 * time.Minute, dur: 1200 * time.Millisecond, proto: "tls", trans: "tcp",
			srcIP: "10.1.1.4", srcPort: 39440, dstIP: "10.1.1.100", dstPort: 443, vlan: 20,
			pktsC2S: 38, pktsS2C: 44, bytesC2S: 18900, bytesS2C: 62400, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "tls", Summary: "TLS 1.3 P-384 + X25519MLKEM768 SNI=git.yuzhian.com.cn",
					Fields: map[string]any{
						"version":       "TLS 1.3",
						"cipher_suite":  "TLS_AES_256_GCM_SHA384",
						"key_exchange":  "X25519MLKEM768",
						"sni":           "git.yuzhian.com.cn",
						"cert_key_type": "ECDSA P-384",
					},
				},
			},
		},
		{
			ago: 53 * time.Minute, dur: 450 * time.Millisecond, proto: "ntp", trans: "udp",
			srcIP: "10.1.1.10", srcPort: 123, dstIP: "162.159.200.123", dstPort: 123, vlan: 20,
			pktsC2S: 2, pktsS2C: 2, bytesC2S: 180, bytesS2C: 180, reason: "idle_timeout",
			logs: []ProtocolLog{
				{
					Protocol: "ntp", Summary: "NTPv4 client/server stratum=3 offset=-0.0012s",
					Fields: map[string]any{
						"version":   4,
						"mode":      "client",
						"stratum":   3,
						"offset_ms": -1.2,
					},
				},
			},
		},
		{
			ago: 57 * time.Minute, dur: 6200 * time.Millisecond, proto: "http", trans: "tcp",
			srcIP: "198.51.100.41", srcPort: 50411, dstIP: "10.1.1.100", dstPort: 80, vlan: 10,
			pktsC2S: 10, pktsS2C: 9, bytesC2S: 1820, bytesS2C: 2140, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "http", Summary: "GET /.env HTTP/1.1 -> 404 Not Found",
					Fields: map[string]any{
						"request":  map[string]any{"method": "GET", "uri": "/.env", "user_agent": "Go-http-client/1.1"},
						"response": map[string]any{"status_code": 404, "server": "Caddy"},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 2, SignatureID: 2031902,
					Signature: "ET SCAN Sensitive Dotfile (/.env) Probing Against Edge Gateway",
					Category:  "Web Application Attack", Source: "suricata", Action: "alert",
					Detail: "uri=/.env status=404",
				},
			},
		},
		{
			ago: 75 * time.Minute, dur: 28 * time.Second, proto: "tls", trans: "tcp",
			srcIP: "10.1.1.33", srcPort: 41880, dstIP: "10.1.1.100", dstPort: 443, vlan: 20,
			pktsC2S: 310, pktsS2C: 420, bytesC2S: 218000, bytesS2C: 3420000, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "tls", Summary: "TLS 1.3 handshake SNI=vault.yuzhian.com.cn",
					Fields: map[string]any{
						"version":      "TLS 1.3",
						"cipher_suite": "TLS_AES_256_GCM_SHA384",
						"sni":          "vault.yuzhian.com.cn",
					},
				},
			},
		},
		{
			ago: 95 * time.Minute, dur: 11 * time.Second, proto: "ssh", trans: "tcp",
			srcIP: "10.8.0.9", srcPort: 56210, dstIP: "10.1.1.2", dstPort: 22, vlan: 10,
			pktsC2S: 148, pktsS2C: 190, bytesC2S: 28400, bytesS2C: 194200, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "ssh", Summary: "SSH-2.0-OpenSSH_9.9 -> PVE host key auth succeeded",
					Fields: map[string]any{
						"client":        map[string]any{"banner": "SSH-2.0-OpenSSH_9.9"},
						"server":        map[string]any{"banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"},
						"kex_algorithm": "sntrup761x25519-sha512@openssh.com",
					},
				},
			},
		},
		{
			ago: 130 * time.Minute, dur: 1400 * time.Millisecond, proto: "dns", trans: "udp",
			srcIP: "10.1.12.71", srcPort: 59904, dstIP: "8.8.8.8", dstPort: 53, vlan: 120,
			pktsC2S: 2, pktsS2C: 2, bytesC2S: 164, bytesS2C: 312, reason: "idle_timeout",
			logs: []ProtocolLog{
				{
					Protocol: "dns", Summary: "A download.free-crack-tools.xyz -> 192.0.2.88",
					Fields: map[string]any{
						"rcode":     "NOERROR",
						"questions": []map[string]any{{"name": "download.free-crack-tools.xyz", "type": "A"}},
						"answers":   []map[string]any{{"name": "download.free-crack-tools.xyz", "type": "A", "ip": "192.0.2.88"}},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 3, SignatureID: 900412,
					Signature: "Omniel Rule: Workstation Bypassed Internal AdGuard DNS (Direct 8.8.8.8 Query)",
					Category:  "Policy Violation", Source: "rule", Action: "alert",
					Detail: "resolver=8.8.8.8 qname=download.free-crack-tools.xyz",
				},
			},
		},
		{
			ago: 210 * time.Minute, dur: 540 * time.Second, proto: "tls", trans: "tcp",
			srcIP: "10.1.1.12", srcPort: 38290, dstIP: "10.1.1.30", dstPort: 443, vlan: 20,
			pktsC2S: 4120, pktsS2C: 11840, bytesC2S: 3210000, bytesS2C: 142800000, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "tls", Summary: "TLS 1.3 package mirror sync (142.8 MB)",
					Fields: map[string]any{
						"version": "TLS 1.3",
						"sni":     "cache.internal.yuzhian.com.cn",
					},
				},
			},
		},
		{
			ago: 320 * time.Minute, dur: 45 * time.Second, proto: "smb2", trans: "tcp",
			srcIP: "10.1.12.22", srcPort: 50112, dstIP: "10.1.1.34", dstPort: 445, vlan: 120,
			pktsC2S: 510, pktsS2C: 690, bytesC2S: 1280400, bytesS2C: 4820100, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "smb2", Summary: "SMB 3.1.1 share \\\\10.1.1.34\\releases READ report.pdf",
					Fields: map[string]any{
						"dialect": "SMB 3.1.1",
						"share":   `\\10.1.1.34\releases`,
						"file":    "Q4-security-audit.pdf",
					},
				},
			},
		},
		{
			ago: 480 * time.Minute, dur: 900 * time.Millisecond, proto: "http", trans: "tcp",
			srcIP: "10.1.1.14", srcPort: 46722, dstIP: "10.1.1.3", dstPort: 7890, vlan: 20,
			pktsC2S: 26, pktsS2C: 34, bytesC2S: 4120, bytesS2C: 44900, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "http", Summary: "CONNECT proxy.golang.org:443 HTTP/1.1 -> 200 Connection Established",
					Fields: map[string]any{
						"request":  map[string]any{"method": "CONNECT", "uri": "proxy.golang.org:443"},
						"response": map[string]any{"status_code": 200},
					},
				},
			},
		},
		{
			ago: 640 * time.Minute, dur: 18 * time.Millisecond, proto: "dns", trans: "udp",
			srcIP: "10.1.1.180", srcPort: 54120, dstIP: "10.1.1.21", dstPort: 53, vlan: 20,
			pktsC2S: 1, pktsS2C: 1, bytesC2S: 72, bytesS2C: 118, reason: "idle_timeout",
			logs: []ProtocolLog{
				{
					Protocol: "dns", Summary: "AAAA monitor.internal.yuzhian.com.cn -> NOERROR",
					Fields: map[string]any{
						"rcode":     "NOERROR",
						"questions": []map[string]any{{"name": "monitor.internal.yuzhian.com.cn", "type": "AAAA"}},
					},
				},
			},
		},
		{
			ago: 840 * time.Minute, dur: 2400 * time.Millisecond, proto: "http", trans: "tcp",
			srcIP: "172.16.40.8", srcPort: 39812, dstIP: "10.1.1.100", dstPort: 80, vlan: 10,
			pktsC2S: 12, pktsS2C: 10, bytesC2S: 2480, bytesS2C: 1980, flagsC2S: 0x1b, flagsS2C: 0x1b, reason: "fin",
			logs: []ProtocolLog{
				{
					Protocol: "http", Summary: "GET /wp-login.php HTTP/1.1 -> 404 Not Found",
					Fields: map[string]any{
						"request":  map[string]any{"method": "GET", "uri": "/wp-login.php", "user_agent": "Mozilla/5.0 zgrab/0.x"},
						"response": map[string]any{"status_code": 404},
					},
				},
			},
			alerts: []Alert{
				{
					SeverityNum: 3, SignatureID: 2018412,
					Signature: "ET SCAN ZGrab Automated CMS Path Enumeration",
					Category:  "Reconnaissance", Source: "suricata", Action: "alert",
					Detail: "uri=/wp-login.php",
				},
			},
		},
	}

	protoSeq := 1
	alertSeq := 1
	for _, sd := range seeds {
		last := now.Add(-sd.ago)
		first := last.Add(-sd.dur)
		cid := pipeline.CommunityID(sd.trans, netip.MustParseAddr(sd.srcIP), netip.MustParseAddr(sd.dstIP), sd.srcPort, sd.dstPort)
		fl := Flow{
			CommunityID:         cid,
			Transport:           sd.trans,
			SrcIP:               sd.srcIP,
			DstIP:               sd.dstIP,
			SrcPort:             sd.srcPort,
			DstPort:             sd.dstPort,
			VLAN:                sd.vlan,
			FirstSeenNs:         first.UnixNano(),
			LastSeenNs:          last.UnixNano(),
			DurationNs:          sd.dur.Nanoseconds(),
			PacketsC2S:          sd.pktsC2S,
			PacketsS2C:          sd.pktsS2C,
			TotalPackets:        sd.pktsC2S + sd.pktsS2C,
			BytesC2S:            sd.bytesC2S,
			BytesS2C:            sd.bytesS2C,
			TotalBytes:          sd.bytesC2S + sd.bytesS2C,
			TCPFlagsC2S:         sd.flagsC2S,
			TCPFlagsS2C:         sd.flagsS2C,
			CloseReason:         sd.reason,
			ApplicationProtocol: sd.proto,
			AlertCount:          len(sd.alerts),
		}
		s.flows = append(s.flows, fl)

		for idx, pl := range sd.logs {
			pl.ID = fmt.Sprintf("pl-%04d", protoSeq)
			protoSeq++
			pl.TimestampNs = first.Add(time.Duration(idx+1) * 20 * time.Millisecond).UnixNano()
			pl.CommunityID = cid
			pl.VLAN = &sd.vlan
			pl.Transport = sd.trans
			pl.SrcIP = sd.srcIP
			pl.SrcPort = sd.srcPort
			pl.DstIP = sd.dstIP
			pl.DstPort = sd.dstPort
			s.protocols = append(s.protocols, pl)
		}

		for idx, al := range sd.alerts {
			al.ID = fmt.Sprintf("al-%04d", alertSeq)
			alertSeq++
			al.TimestampNs = last.Add(-time.Duration(idx) * 150 * time.Millisecond).UnixNano()
			al.CommunityID = cid
			al.VLAN = &sd.vlan
			al.SrcIP = sd.srcIP
			al.SrcPort = sd.srcPort
			al.DstIP = sd.dstIP
			al.DstPort = sd.dstPort
			al.Transport = sd.trans
			al.AppProto = sd.proto
			al.Type = "alert"
			al.Severity = severityName(al.SeverityNum)
			s.alerts = append(s.alerts, al)
		}
	}
}

func matchFlow(fl Flow, f FlowFilter) bool {
	if f.StartNs > 0 && fl.LastSeenNs < f.StartNs {
		return false
	}
	if f.EndNs > 0 && fl.FirstSeenNs > f.EndNs {
		return false
	}
	if f.IP != "" && fl.SrcIP != f.IP && fl.DstIP != f.IP {
		return false
	}
	if f.SrcIP != "" && fl.SrcIP != f.SrcIP {
		return false
	}
	if f.DstIP != "" && fl.DstIP != f.DstIP {
		return false
	}
	if f.Port > 0 && fl.SrcPort != f.Port && fl.DstPort != f.Port {
		return false
	}
	if f.SrcPort > 0 && fl.SrcPort != f.SrcPort {
		return false
	}
	if f.DstPort > 0 && fl.DstPort != f.DstPort {
		return false
	}
	if f.Protocol != "" && !strings.EqualFold(protocolLabel(fl), f.Protocol) {
		return false
	}
	if f.Transport != "" && pipeline.CanonicalTransport(fl.Transport) != pipeline.CanonicalTransport(f.Transport) {
		return false
	}
	if f.CommunityID != "" && fl.CommunityID != f.CommunityID {
		return false
	}
	if f.Query != "" {
		q := strings.ToLower(f.Query)
		if !strings.Contains(strings.ToLower(fl.SrcIP), q) &&
			!strings.Contains(strings.ToLower(fl.DstIP), q) &&
			!strings.Contains(strings.ToLower(fl.CommunityID), q) &&
			!strings.Contains(strings.ToLower(fl.ApplicationProtocol), q) &&
			!strings.Contains(strings.ToLower(fl.Transport), q) {
			return false
		}
	}
	return true
}

// protocolLabel mirrors protocolExpr.
func protocolLabel(fl Flow) string {
	return cmp.Or(fl.ApplicationProtocol, fl.Transport)
}

func matchProtocol(p ProtocolLog, f ProtocolFilter) bool {
	if f.StartNs > 0 && p.TimestampNs < f.StartNs {
		return false
	}
	if f.EndNs > 0 && p.TimestampNs > f.EndNs {
		return false
	}
	if f.Protocol != "" && !strings.EqualFold(p.Protocol, f.Protocol) {
		return false
	}
	if f.CommunityID != "" && p.CommunityID != f.CommunityID {
		return false
	}
	if f.IP != "" && p.SrcIP != f.IP && p.DstIP != f.IP {
		return false
	}
	if f.Query != "" {
		q := strings.ToLower(f.Query)
		if strings.Contains(strings.ToLower(p.Summary), q) ||
			strings.Contains(strings.ToLower(p.CommunityID), q) ||
			strings.Contains(strings.ToLower(p.SrcIP), q) ||
			strings.Contains(strings.ToLower(p.DstIP), q) {
			return true
		}
		if len(p.Fields) > 0 {
			b, _ := json.Marshal(p.Fields)
			if strings.Contains(strings.ToLower(string(b)), q) {
				return true
			}
		}
		return false
	}
	return true
}

func matchAlert(a Alert, f AlertFilter) bool {
	if f.StartNs > 0 && a.TimestampNs < f.StartNs {
		return false
	}
	if f.EndNs > 0 && a.TimestampNs > f.EndNs {
		return false
	}
	if f.Severity != "" && !strings.EqualFold(a.Severity, f.Severity) {
		return false
	}
	if f.CommunityID != "" && a.CommunityID != f.CommunityID {
		return false
	}
	if f.IP != "" && a.SrcIP != f.IP && a.DstIP != f.IP {
		return false
	}
	if f.Source != "" && !strings.EqualFold(a.Source, f.Source) {
		return false
	}
	if f.Category != "" && !strings.EqualFold(a.Category, f.Category) {
		return false
	}
	if f.Query != "" {
		q := strings.ToLower(f.Query)
		if !strings.Contains(strings.ToLower(a.Signature), q) &&
			!strings.Contains(strings.ToLower(a.Category), q) &&
			!strings.Contains(strings.ToLower(a.SrcIP), q) &&
			!strings.Contains(strings.ToLower(a.DstIP), q) &&
			!strings.Contains(strings.ToLower(a.CommunityID), q) {
			return false
		}
	}
	return true
}

func sortFlows(flows []Flow, sortBy, order string) {
	asc := strings.EqualFold(order, "asc")
	sort.Slice(flows, func(i, j int) bool {
		var less bool
		switch strings.ToLower(sortBy) {
		case "first_seen":
			less = flows[i].FirstSeenNs < flows[j].FirstSeenNs
		case "bytes":
			less = flows[i].TotalBytes < flows[j].TotalBytes
		case "packets":
			less = flows[i].TotalPackets < flows[j].TotalPackets
		default:
			less = flows[i].LastSeenNs < flows[j].LastSeenNs
		}
		if asc {
			return less
		}
		return !less
	})
}

func normalizePage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 25
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return page, pageSize
}

// pageOffset is the number of rows before page. It saturates instead of
// overflowing, so a page past the end is empty however large its number is.
func pageOffset(page, pageSize int) int {
	return min(page-1, math.MaxInt/pageSize) * pageSize
}

func sliceBounds(total, page, pageSize int) (int, int) {
	start := pageOffset(page, pageSize)
	if start >= total {
		return total, total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return start, end
}

func emptySeverityCounts() map[string]int {
	return map[string]int{
		SeverityHigh:   0,
		SeverityMedium: 0,
		SeverityLow:    0,
	}
}
