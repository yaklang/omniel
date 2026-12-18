package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ClickHouseSchema concentrates every ClickHouse table and column assumption
// in one place so aligning with internal/sink/clickhouse DDL only touches
// this file.
//
// Assumed DDL (derived from docs/architecture.md and pipeline.FlowRecord):
//
//	flows (
//	    community_id String, transport LowCardinality(String),
//	    src_ip String, dst_ip String, src_port UInt16, dst_port UInt16,
//	    vlan UInt16, first_seen_ns Int64, last_seen_ns Int64,
//	    packets_c2s UInt64, packets_s2c UInt64,
//	    bytes_c2s UInt64, bytes_s2c UInt64,
//	    tcp_flags_c2s UInt8, tcp_flags_s2c UInt8,
//	    close_reason LowCardinality(String),
//	    application_protocol LowCardinality(String)
//	)
//
//	protocol_logs (
//	    id String, ts_ns Int64, community_id String,
//	    protocol LowCardinality(String), transport LowCardinality(String),
//	    src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
//	    summary String, fields_json String
//	)
//
//	alerts (
//	    id String, ts_ns Int64, community_id String,
//	    severity LowCardinality(String), severity_num UInt8,
//	    signature_id UInt64, signature String, category LowCardinality(String),
//	    source LowCardinality(String),
//	    src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
//	    transport LowCardinality(String), protocol LowCardinality(String),
//	    action LowCardinality(String), metadata_json String
//	)
//
//	capture_stats (
//	    ts_ns Int64, bps Float64, pps Float64,
//	    dropped_packets UInt64, active_flows UInt64, capture_cores UInt16
//	)
type ClickHouseSchema struct {
	Database     string
	FlowsTable   string
	ProtoTable   string
	AlertsTable  string
	StatsTable   string
}

// DefaultClickHouseSchema returns the assumed table layout under database "omniel".
func DefaultClickHouseSchema() ClickHouseSchema {
	return ClickHouseSchema{
		Database:    "omniel",
		FlowsTable:  "flows",
		ProtoTable:  "protocol_logs",
		AlertsTable: "alerts",
		StatsTable:  "capture_stats",
	}
}

func (s ClickHouseSchema) table(name string) string {
	if s.Database == "" || strings.Contains(name, ".") {
		return name
	}
	return s.Database + "." + name
}

// ClickHouseConfig configures the HTTP ClickHouse query backend.
type ClickHouseConfig struct {
	Endpoint string // e.g. "http://127.0.0.1:8123"
	Username string
	Password string
	Schema   ClickHouseSchema
	Timeout  time.Duration
	Client   *http.Client
}

// ClickHouseStore queries ClickHouse over its native HTTP interface using
// parameterized queries (param_<name>) and JSONEachRow output.
type ClickHouseStore struct {
	endpoint string
	username string
	password string
	schema   ClickHouseSchema
	client   *http.Client
}

// NewClickHouseStore constructs a ClickHouse-backed Store.
func NewClickHouseStore(cfg ClickHouseConfig) (*ClickHouseStore, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("clickhouse endpoint is required")
	}
	schema := cfg.Schema
	def := DefaultClickHouseSchema()
	if schema.Database == "" {
		schema.Database = def.Database
	}
	if schema.FlowsTable == "" {
		schema.FlowsTable = def.FlowsTable
	}
	if schema.ProtoTable == "" {
		schema.ProtoTable = def.ProtoTable
	}
	if schema.AlertsTable == "" {
		schema.AlertsTable = def.AlertsTable
	}
	if schema.StatsTable == "" {
		schema.StatsTable = def.StatsTable
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	return &ClickHouseStore{
		endpoint: strings.TrimRight(cfg.Endpoint, "/"),
		username: cfg.Username,
		password: cfg.Password,
		schema:   schema,
		client:   client,
	}, nil
}

// Health pings ClickHouse via /ping.
func (s *ClickHouseStore) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint+"/ping", nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("clickhouse ping status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// QueryFlows searches flows with filter and pagination.
func (s *ClickHouseStore) QueryFlows(ctx context.Context, f FlowFilter) (PageResult[Flow], error) {
	page, pageSize := normalizePage(f.Page, f.PageSize)
	where, params := buildFlowWhere(f)

	var countRows []struct {
		Total flexInt64 `json:"total"`
	}
	countSQL := fmt.Sprintf("SELECT count() AS total FROM %s %s FORMAT JSONEachRow", s.schema.table(s.schema.FlowsTable), where)
	if err := s.queryRows(ctx, countSQL, params, &countRows); err != nil {
		return PageResult[Flow]{}, err
	}
	total := 0
	if len(countRows) > 0 {
		total = int(countRows[0].Total)
	}

	orderExpr := flowOrderClause(f.SortBy, f.SortOrder)
	offset := (page - 1) * pageSize
	dataParams := cloneParams(params)
	dataParams["limit"] = strconv.Itoa(pageSize)
	dataParams["offset"] = strconv.Itoa(offset)

	dataSQL := fmt.Sprintf(`
SELECT
	community_id, transport, src_ip, dst_ip, src_port, dst_port, vlan,
	first_seen_ns, last_seen_ns,
	packets_c2s, packets_s2c, bytes_c2s, bytes_s2c,
	tcp_flags_c2s, tcp_flags_s2c, close_reason, application_protocol
FROM %s
%s
ORDER BY %s
LIMIT {limit:UInt32} OFFSET {offset:UInt32}
FORMAT JSONEachRow`, s.schema.table(s.schema.FlowsTable), where, orderExpr)

	var raw []chFlowRow
	if err := s.queryRows(ctx, dataSQL, dataParams, &raw); err != nil {
		return PageResult[Flow]{}, err
	}
	items := make([]Flow, len(raw))
	for i, r := range raw {
		items[i] = r.toFlow()
	}

	return PageResult[Flow]{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// GetFlow loads a single session by Community ID along with its protocol logs and alerts.
func (s *ClickHouseStore) GetFlow(ctx context.Context, communityID string) (*FlowDetail, error) {
	if communityID == "" {
		return nil, ErrInvalidQuery
	}
	params := map[string]string{"cid": communityID}
	flowSQL := fmt.Sprintf(`
SELECT
	community_id, transport, src_ip, dst_ip, src_port, dst_port, vlan,
	first_seen_ns, last_seen_ns,
	packets_c2s, packets_s2c, bytes_c2s, bytes_s2c,
	tcp_flags_c2s, tcp_flags_s2c, close_reason, application_protocol
FROM %s
WHERE community_id = {cid:String}
ORDER BY last_seen_ns DESC
LIMIT 1
FORMAT JSONEachRow`, s.schema.table(s.schema.FlowsTable))

	var rows []chFlowRow
	if err := s.queryRows(ctx, flowSQL, params, &rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	flow := rows[0].toFlow()

	protos, err := s.QueryProtocols(ctx, ProtocolFilter{CommunityID: communityID, Page: 1, PageSize: 200})
	if err != nil {
		return nil, err
	}
	alerts, err := s.QueryAlerts(ctx, AlertFilter{CommunityID: communityID, Page: 1, PageSize: 200})
	if err != nil {
		return nil, err
	}
	flow.AlertCount = alerts.Total
	return &FlowDetail{
		Flow:      flow,
		Protocols: protos.Items,
		Alerts:    alerts.Items,
	}, nil
}

// QueryProtocols queries decoded protocol logs.
func (s *ClickHouseStore) QueryProtocols(ctx context.Context, f ProtocolFilter) (PageResult[ProtocolLog], error) {
	page, pageSize := normalizePage(f.Page, f.PageSize)
	where, params := buildProtocolWhere(f)

	var countRows []struct {
		Total flexInt64 `json:"total"`
	}
	countSQL := fmt.Sprintf("SELECT count() AS total FROM %s %s FORMAT JSONEachRow", s.schema.table(s.schema.ProtoTable), where)
	if err := s.queryRows(ctx, countSQL, params, &countRows); err != nil {
		return PageResult[ProtocolLog]{}, err
	}
	total := 0
	if len(countRows) > 0 {
		total = int(countRows[0].Total)
	}

	dataParams := cloneParams(params)
	dataParams["limit"] = strconv.Itoa(pageSize)
	dataParams["offset"] = strconv.Itoa((page - 1) * pageSize)

	dataSQL := fmt.Sprintf(`
SELECT id, ts_ns, community_id, protocol, transport, src_ip, src_port, dst_ip, dst_port, summary, fields_json
FROM %s
%s
ORDER BY ts_ns DESC
LIMIT {limit:UInt32} OFFSET {offset:UInt32}
FORMAT JSONEachRow`, s.schema.table(s.schema.ProtoTable), where)

	var raw []chProtocolRow
	if err := s.queryRows(ctx, dataSQL, dataParams, &raw); err != nil {
		return PageResult[ProtocolLog]{}, err
	}
	items := make([]ProtocolLog, len(raw))
	for i, r := range raw {
		items[i] = r.toProtocolLog()
	}
	return PageResult[ProtocolLog]{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// QueryAlerts queries detection alerts with severity breakdown.
func (s *ClickHouseStore) QueryAlerts(ctx context.Context, f AlertFilter) (AlertPageResult, error) {
	page, pageSize := normalizePage(f.Page, f.PageSize)
	where, params := buildAlertWhere(f)

	var countRows []struct {
		Total flexInt64 `json:"total"`
	}
	countSQL := fmt.Sprintf("SELECT count() AS total FROM %s %s FORMAT JSONEachRow", s.schema.table(s.schema.AlertsTable), where)
	if err := s.queryRows(ctx, countSQL, params, &countRows); err != nil {
		return AlertPageResult{}, err
	}
	total := 0
	if len(countRows) > 0 {
		total = int(countRows[0].Total)
	}

	sevSQL := fmt.Sprintf("SELECT severity, count() AS cnt FROM %s %s GROUP BY severity FORMAT JSONEachRow", s.schema.table(s.schema.AlertsTable), where)
	var sevRows []struct {
		Severity string    `json:"severity"`
		Count    flexInt64 `json:"cnt"`
	}
	if err := s.queryRows(ctx, sevSQL, params, &sevRows); err != nil {
		return AlertPageResult{}, err
	}
	sevCounts := emptySeverityCounts()
	for _, r := range sevRows {
		sevCounts[strings.ToLower(r.Severity)] = int(r.Count)
	}

	dataParams := cloneParams(params)
	dataParams["limit"] = strconv.Itoa(pageSize)
	dataParams["offset"] = strconv.Itoa((page - 1) * pageSize)

	dataSQL := fmt.Sprintf(`
SELECT id, ts_ns, community_id, severity, severity_num, signature_id, signature, category,
       source, src_ip, src_port, dst_ip, dst_port, transport, protocol, action, metadata_json
FROM %s
%s
ORDER BY ts_ns DESC
LIMIT {limit:UInt32} OFFSET {offset:UInt32}
FORMAT JSONEachRow`, s.schema.table(s.schema.AlertsTable), where)

	var raw []chAlertRow
	if err := s.queryRows(ctx, dataSQL, dataParams, &raw); err != nil {
		return AlertPageResult{}, err
	}
	items := make([]Alert, len(raw))
	for i, r := range raw {
		items[i] = r.toAlert()
	}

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

// QueryOverview aggregates throughput timeline, protocol breakdown and recent alerts.
func (s *ClickHouseStore) QueryOverview(ctx context.Context, window time.Duration) (Overview, error) {
	if window <= 0 {
		window = time.Hour
	}
	now := time.Now().UTC()
	startNs := now.Add(-window).UnixNano()
	params := map[string]string{"start_ns": strconv.FormatInt(startNs, 10)}

	// 1. Timeline from capture_stats
	statsSQL := fmt.Sprintf(`
SELECT ts_ns, bps, pps, dropped_packets, active_flows, capture_cores
FROM %s
WHERE ts_ns >= {start_ns:Int64}
ORDER BY ts_ns ASC
FORMAT JSONEachRow`, s.schema.table(s.schema.StatsTable))
	var statRows []struct {
		TsNs           flexInt64  `json:"ts_ns"`
		BPS            float64    `json:"bps"`
		PPS            float64    `json:"pps"`
		DroppedPackets flexUint64 `json:"dropped_packets"`
		ActiveFlows    flexUint64 `json:"active_flows"`
		CaptureCores   int        `json:"capture_cores"`
	}
	if err := s.queryRows(ctx, statsSQL, params, &statRows); err != nil {
		return Overview{}, err
	}

	timeline := make([]TimelinePoint, len(statRows))
	var metrics LiveMetrics
	metrics.AlertsBySeverity = emptySeverityCounts()
	var totalDropped uint64
	for i, r := range statRows {
		timeline[i] = TimelinePoint{
			TimestampNs:    int64(r.TsNs),
			BPS:            r.BPS,
			PPS:            r.PPS,
			DroppedPackets: uint64(r.DroppedPackets),
		}
		totalDropped += uint64(r.DroppedPackets)
	}
	if len(statRows) > 0 {
		last := statRows[len(statRows)-1]
		metrics.BPS = last.BPS
		metrics.PPS = last.PPS
		metrics.ActiveFlows = uint64(last.ActiveFlows)
		metrics.CaptureCores = last.CaptureCores
		metrics.DroppedPackets = totalDropped
		if last.PPS > 0 {
			estTotalPkts := last.PPS * window.Seconds()
			if estTotalPkts > 0 {
				metrics.DropRate = float64(totalDropped) / estTotalPkts
			}
		}
	}

	// 2. Protocol distribution
	protoSQL := fmt.Sprintf(`
SELECT
	if(application_protocol = '', transport, application_protocol) AS protocol,
	count() AS flows,
	sum(bytes_c2s + bytes_s2c) AS bytes,
	sum(packets_c2s + packets_s2c) AS packets
FROM %s
WHERE last_seen_ns >= {start_ns:Int64}
GROUP BY protocol
ORDER BY bytes DESC
LIMIT 12
FORMAT JSONEachRow`, s.schema.table(s.schema.FlowsTable))
	var protoRows []struct {
		Protocol string     `json:"protocol"`
		Flows    flexUint64 `json:"flows"`
		Bytes    flexUint64 `json:"bytes"`
		Packets  flexUint64 `json:"packets"`
	}
	if err := s.queryRows(ctx, protoSQL, params, &protoRows); err != nil {
		return Overview{}, err
	}
	protocols := make([]ProtocolStat, len(protoRows))
	for i, r := range protoRows {
		protocols[i] = ProtocolStat{
			Protocol: r.Protocol,
			Flows:    uint64(r.Flows),
			Bytes:    uint64(r.Bytes),
			Packets:  uint64(r.Packets),
		}
		metrics.TotalFlows += uint64(r.Flows)
	}

	// 3. Recent alerts & top flows
	alertsRes, err := s.QueryAlerts(ctx, AlertFilter{StartNs: startNs, Page: 1, PageSize: 8})
	if err != nil {
		return Overview{}, err
	}
	metrics.AlertsTotal = alertsRes.Total
	metrics.AlertsBySeverity = alertsRes.SeverityCounts

	topFlowsRes, err := s.QueryFlows(ctx, FlowFilter{
		StartNs:   startNs,
		SortBy:    "bytes",
		SortOrder: "desc",
		Page:      1,
		PageSize:  6,
	})
	if err != nil {
		return Overview{}, err
	}

	return Overview{
		Window:        window.String(),
		GeneratedAtNs: now.UnixNano(),
		Metrics:       metrics,
		Timeline:      timeline,
		Protocols:     protocols,
		RecentAlerts:  alertsRes.Items,
		TopFlows:      topFlowsRes.Items,
	}, nil
}

func (s *ClickHouseStore) queryRows(ctx context.Context, sql string, params map[string]string, dst any) error {
	q := url.Values{}
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	endpoint := s.endpoint + "/"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(sql))
	if err != nil {
		return err
	}
	if s.username != "" {
		req.Header.Set("X-ClickHouse-User", s.username)
	}
	if s.password != "" {
		req.Header.Set("X-ClickHouse-Key", s.password)
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("clickhouse query failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("clickhouse HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	return decodeJSONEachRow(resp.Body, dst)
}

func decodeJSONEachRow(r io.Reader, dst any) error {
	var buf bytes.Buffer
	buf.WriteByte('[')
	scanner := bufio.NewScanner(r)
	// Allow up to 4 MiB per protocol log line (large shark field trees).
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	first := true
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		buf.Write(line)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	buf.WriteByte(']')
	return json.Unmarshal(buf.Bytes(), dst)
}

func buildFlowWhere(f FlowFilter) (string, map[string]string) {
	var conds []string
	params := map[string]string{}
	if f.StartNs > 0 {
		conds = append(conds, "last_seen_ns >= {start_ns:Int64}")
		params["start_ns"] = strconv.FormatInt(f.StartNs, 10)
	}
	if f.EndNs > 0 {
		conds = append(conds, "first_seen_ns <= {end_ns:Int64}")
		params["end_ns"] = strconv.FormatInt(f.EndNs, 10)
	}
	if f.IP != "" {
		conds = append(conds, "(src_ip = {ip:String} OR dst_ip = {ip:String})")
		params["ip"] = f.IP
	}
	if f.SrcIP != "" {
		conds = append(conds, "src_ip = {src_ip:String}")
		params["src_ip"] = f.SrcIP
	}
	if f.DstIP != "" {
		conds = append(conds, "dst_ip = {dst_ip:String}")
		params["dst_ip"] = f.DstIP
	}
	if f.Port > 0 {
		conds = append(conds, "(src_port = {port:UInt16} OR dst_port = {port:UInt16})")
		params["port"] = strconv.Itoa(int(f.Port))
	}
	if f.SrcPort > 0 {
		conds = append(conds, "src_port = {src_port:UInt16}")
		params["src_port"] = strconv.Itoa(int(f.SrcPort))
	}
	if f.DstPort > 0 {
		conds = append(conds, "dst_port = {dst_port:UInt16}")
		params["dst_port"] = strconv.Itoa(int(f.DstPort))
	}
	if f.Protocol != "" {
		conds = append(conds, "lower(application_protocol) = lower({protocol:String})")
		params["protocol"] = f.Protocol
	}
	if f.Transport != "" {
		conds = append(conds, "lower(transport) = lower({transport:String})")
		params["transport"] = f.Transport
	}
	if f.CommunityID != "" {
		conds = append(conds, "community_id = {cid:String}")
		params["cid"] = f.CommunityID
	}
	if f.Query != "" {
		conds = append(conds, "(positionCaseInsensitive(src_ip, {q:String}) > 0 OR positionCaseInsensitive(dst_ip, {q:String}) > 0 OR positionCaseInsensitive(community_id, {q:String}) > 0 OR positionCaseInsensitive(application_protocol, {q:String}) > 0)")
		params["q"] = f.Query
	}
	if len(conds) == 0 {
		return "", params
	}
	return "WHERE " + strings.Join(conds, " AND "), params
}

func buildProtocolWhere(f ProtocolFilter) (string, map[string]string) {
	var conds []string
	params := map[string]string{}
	if f.StartNs > 0 {
		conds = append(conds, "ts_ns >= {start_ns:Int64}")
		params["start_ns"] = strconv.FormatInt(f.StartNs, 10)
	}
	if f.EndNs > 0 {
		conds = append(conds, "ts_ns <= {end_ns:Int64}")
		params["end_ns"] = strconv.FormatInt(f.EndNs, 10)
	}
	if f.Protocol != "" {
		conds = append(conds, "lower(protocol) = lower({protocol:String})")
		params["protocol"] = f.Protocol
	}
	if f.CommunityID != "" {
		conds = append(conds, "community_id = {cid:String}")
		params["cid"] = f.CommunityID
	}
	if f.IP != "" {
		conds = append(conds, "(src_ip = {ip:String} OR dst_ip = {ip:String})")
		params["ip"] = f.IP
	}
	if f.Query != "" {
		conds = append(conds, "(positionCaseInsensitive(summary, {q:String}) > 0 OR positionCaseInsensitive(fields_json, {q:String}) > 0 OR positionCaseInsensitive(community_id, {q:String}) > 0)")
		params["q"] = f.Query
	}
	if len(conds) == 0 {
		return "", params
	}
	return "WHERE " + strings.Join(conds, " AND "), params
}

func buildAlertWhere(f AlertFilter) (string, map[string]string) {
	var conds []string
	params := map[string]string{}
	if f.StartNs > 0 {
		conds = append(conds, "ts_ns >= {start_ns:Int64}")
		params["start_ns"] = strconv.FormatInt(f.StartNs, 10)
	}
	if f.EndNs > 0 {
		conds = append(conds, "ts_ns <= {end_ns:Int64}")
		params["end_ns"] = strconv.FormatInt(f.EndNs, 10)
	}
	if f.Severity != "" {
		conds = append(conds, "lower(severity) = lower({severity:String})")
		params["severity"] = numToSeverity(severityToNum(f.Severity))
	}
	if f.CommunityID != "" {
		conds = append(conds, "community_id = {cid:String}")
		params["cid"] = f.CommunityID
	}
	if f.IP != "" {
		conds = append(conds, "(src_ip = {ip:String} OR dst_ip = {ip:String})")
		params["ip"] = f.IP
	}
	if f.Source != "" {
		conds = append(conds, "lower(source) = lower({source:String})")
		params["source"] = f.Source
	}
	if f.Category != "" {
		conds = append(conds, "lower(category) = lower({category:String})")
		params["category"] = f.Category
	}
	if f.Query != "" {
		conds = append(conds, "(positionCaseInsensitive(signature, {q:String}) > 0 OR positionCaseInsensitive(category, {q:String}) > 0 OR positionCaseInsensitive(src_ip, {q:String}) > 0 OR positionCaseInsensitive(dst_ip, {q:String}) > 0 OR positionCaseInsensitive(community_id, {q:String}) > 0)")
		params["q"] = f.Query
	}
	if len(conds) == 0 {
		return "", params
	}
	return "WHERE " + strings.Join(conds, " AND "), params
}

func flowOrderClause(sortBy, order string) string {
	dir := "DESC"
	if strings.EqualFold(order, "asc") {
		dir = "ASC"
	}
	switch strings.ToLower(sortBy) {
	case "first_seen":
		return "first_seen_ns " + dir
	case "bytes":
		return "(bytes_c2s + bytes_s2c) " + dir
	case "packets":
		return "(packets_c2s + packets_s2c) " + dir
	default:
		return "last_seen_ns " + dir
	}
}

func cloneParams(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ClickHouse JSONEachRow encodes Int64/UInt64 as JSON strings by default.
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*f = 0
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return err
		}
		*f = flexInt64(v)
		return nil
	}
	var v int64
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*f = flexInt64(v)
	return nil
}

type flexUint64 uint64

func (f *flexUint64) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*f = 0
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return err
		}
		*f = flexUint64(v)
		return nil
	}
	var v uint64
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*f = flexUint64(v)
	return nil
}

type chFlowRow struct {
	CommunityID         string     `json:"community_id"`
	Transport           string     `json:"transport"`
	SrcIP               string     `json:"src_ip"`
	DstIP               string     `json:"dst_ip"`
	SrcPort             uint16     `json:"src_port"`
	DstPort             uint16     `json:"dst_port"`
	VLAN                uint16     `json:"vlan"`
	FirstSeenNs         flexInt64  `json:"first_seen_ns"`
	LastSeenNs          flexInt64  `json:"last_seen_ns"`
	PacketsC2S          flexUint64 `json:"packets_c2s"`
	PacketsS2C          flexUint64 `json:"packets_s2c"`
	BytesC2S            flexUint64 `json:"bytes_c2s"`
	BytesS2C            flexUint64 `json:"bytes_s2c"`
	TCPFlagsC2S         uint8      `json:"tcp_flags_c2s"`
	TCPFlagsS2C         uint8      `json:"tcp_flags_s2c"`
	CloseReason         string     `json:"close_reason"`
	ApplicationProtocol string     `json:"application_protocol"`
}

func (r chFlowRow) toFlow() Flow {
	dur := int64(r.LastSeenNs) - int64(r.FirstSeenNs)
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
		FirstSeenNs:         int64(r.FirstSeenNs),
		LastSeenNs:          int64(r.LastSeenNs),
		DurationNs:          dur,
		PacketsC2S:          uint64(r.PacketsC2S),
		PacketsS2C:          uint64(r.PacketsS2C),
		TotalPackets:        uint64(r.PacketsC2S) + uint64(r.PacketsS2C),
		BytesC2S:            uint64(r.BytesC2S),
		BytesS2C:            uint64(r.BytesS2C),
		TotalBytes:          uint64(r.BytesC2S) + uint64(r.BytesS2C),
		TCPFlagsC2S:         r.TCPFlagsC2S,
		TCPFlagsS2C:         r.TCPFlagsS2C,
		CloseReason:         r.CloseReason,
		ApplicationProtocol: r.ApplicationProtocol,
	}
}

type chProtocolRow struct {
	ID          string          `json:"id"`
	TimestampNs flexInt64       `json:"ts_ns"`
	CommunityID string          `json:"community_id"`
	Protocol    string          `json:"protocol"`
	Transport   string          `json:"transport"`
	SrcIP       string          `json:"src_ip"`
	SrcPort     uint16          `json:"src_port"`
	DstIP       string          `json:"dst_ip"`
	DstPort     uint16          `json:"dst_port"`
	Summary     string          `json:"summary"`
	FieldsJSON  json.RawMessage `json:"fields_json"`
}

func (r chProtocolRow) toProtocolLog() ProtocolLog {
	return ProtocolLog{
		ID:          r.ID,
		TimestampNs: int64(r.TimestampNs),
		CommunityID: r.CommunityID,
		Protocol:    r.Protocol,
		Transport:   r.Transport,
		SrcIP:       r.SrcIP,
		SrcPort:     r.SrcPort,
		DstIP:       r.DstIP,
		DstPort:     r.DstPort,
		Summary:     r.Summary,
		Fields:      parseJSONMap(r.FieldsJSON),
	}
}

type chAlertRow struct {
	ID           string          `json:"id"`
	TimestampNs  flexInt64       `json:"ts_ns"`
	CommunityID  string          `json:"community_id"`
	Severity     string          `json:"severity"`
	SeverityNum  int             `json:"severity_num"`
	SignatureID  flexUint64      `json:"signature_id"`
	Signature    string          `json:"signature"`
	Category     string          `json:"category"`
	Source       string          `json:"source"`
	SrcIP        string          `json:"src_ip"`
	SrcPort      uint16          `json:"src_port"`
	DstIP        string          `json:"dst_ip"`
	DstPort      uint16          `json:"dst_port"`
	Transport    string          `json:"transport"`
	Protocol     string          `json:"protocol"`
	Action       string          `json:"action"`
	MetadataJSON json.RawMessage `json:"metadata_json"`
}

func (r chAlertRow) toAlert() Alert {
	sev := strings.ToLower(r.Severity)
	sevNum := r.SeverityNum
	if sev == "" {
		sev = numToSeverity(sevNum)
	}
	if sevNum == 0 {
		sevNum = severityToNum(sev)
	}
	return Alert{
		ID:          r.ID,
		TimestampNs: int64(r.TimestampNs),
		CommunityID: r.CommunityID,
		Severity:    sev,
		SeverityNum: sevNum,
		SignatureID: uint64(r.SignatureID),
		Signature:   r.Signature,
		Category:    r.Category,
		Source:      r.Source,
		SrcIP:       r.SrcIP,
		SrcPort:     r.SrcPort,
		DstIP:       r.DstIP,
		DstPort:     r.DstPort,
		Transport:   r.Transport,
		Protocol:    r.Protocol,
		Action:      r.Action,
		Metadata:    parseJSONMap(r.MetadataJSON),
	}
}

func parseJSONMap(raw json.RawMessage) map[string]any {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	// If stored as JSON string column, unwrap once.
	if raw[0] == '"' {
		var inner string
		if err := json.Unmarshal(raw, &inner); err != nil || strings.TrimSpace(inner) == "" {
			return nil
		}
		raw = []byte(inner)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return map[string]any{"_raw": string(raw)}
	}
	return m
}
