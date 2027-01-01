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
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/omniel/internal/schema"
)

// ClickHouseSchema names the tables written by internal/sink/clickhouse
// (DDL generated from internal/schema). Flows come from the conn table,
// alerts from the alerts table and protocol logs from every other table
// in schema.Tables.
type ClickHouseSchema struct {
	Database    string
	ConnTable   string
	AlertsTable string
	ProbePrefix string // set only for fleet Merge tables
}

// DefaultClickHouseSchema returns the sink's table layout under database "omniel".
func DefaultClickHouseSchema() ClickHouseSchema {
	return ClickHouseSchema{Database: "omniel", ConnTable: "conn", AlertsTable: "alerts"}
}

func (s ClickHouseSchema) table(name string) string {
	if s.Database == "" || strings.Contains(name, ".") {
		return name
	}
	return s.Database + "." + name
}

// protocolTables are the per-protocol log tables.
var protocolTables = func() []string {
	var out []string
	for _, t := range schema.Tables {
		if t.Name != "conn" && t.Name != "alerts" {
			out = append(out, t.Name)
		}
	}
	return out
}()

// labeledTables hold several protocols in a protocol column, which labels
// their rows and matches the protocol filter besides the table name.
var labeledTables = func() map[string]bool {
	out := map[string]bool{}
	for _, t := range schema.Tables {
		rt := reflect.TypeOf(t.Row).Elem()
		for i := 0; i < rt.NumField(); i++ {
			if rt.Field(i).Tag.Get("ch") == "protocol" {
				out[t.Name] = true
			}
		}
	}
	return out
}()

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
	if schema.ConnTable == "" {
		schema.ConnTable = def.ConnTable
	}
	if schema.AlertsTable == "" {
		schema.AlertsTable = def.AlertsTable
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
	where, params, err := buildFlowWhere(f)
	if err != nil {
		return PageResult[Flow]{}, err
	}
	conn := s.schema.table(s.schema.ConnTable)
	total, err := s.count(ctx, "SELECT count() AS total FROM "+conn+" "+where, params)
	if err != nil {
		return PageResult[Flow]{}, err
	}
	params["limit"] = strconv.Itoa(pageSize)
	params["offset"] = strconv.Itoa(pageOffset(page, pageSize))
	var raw []chFlowRow
	err = s.queryRows(ctx, fmt.Sprintf("SELECT %s FROM %s %s ORDER BY %s LIMIT {limit:UInt32} OFFSET {offset:UInt64} FORMAT JSONEachRow",
		s.connColumns(), conn, where, flowOrderClause(f.SortBy, f.SortOrder)), params, &raw)
	if err != nil {
		return PageResult[Flow]{}, err
	}
	items := make([]Flow, len(raw))
	for i, r := range raw {
		items[i] = r.toFlow(s.schema.ProbePrefix)
	}
	return PageResult[Flow]{Items: items, Total: total, Page: page, PageSize: pageSize}, nil
}

// GetFlow loads a single session by Community ID along with its protocol logs and alerts.
func (s *ClickHouseStore) GetFlow(ctx context.Context, communityID string) (*FlowDetail, error) {
	return s.GetFlowOnProbe(ctx, communityID, "")
}

// GetFlowOnProbe selects the latest matching flow, optionally on a specific probe.
func (s *ClickHouseStore) GetFlowOnProbe(ctx context.Context, communityID, probe string) (*FlowDetail, error) {
	if communityID == "" || (probe != "" && s.schema.ProbePrefix == "") {
		return nil, ErrInvalidQuery
	}
	var w where
	w.add("community_id = {cid:String}", "cid", communityID)
	if probe != "" {
		w.probe(s.schema.ProbePrefix + probe)
	}
	filter, params, _ := w.build()
	var rows []chFlowRow
	err := s.queryRows(ctx, fmt.Sprintf("SELECT %s FROM %s %s ORDER BY %s DESC LIMIT 1 FORMAT JSONEachRow",
		s.connColumns(), s.schema.table(s.schema.ConnTable), filter, lastSeenExpr), params, &rows)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	flow := rows[0].toFlow(s.schema.ProbePrefix)
	db := rows[0].ProbeDB
	protos, err := s.QueryProtocols(ctx, ProtocolFilter{CommunityID: communityID, probeDB: db, flowVLAN: &rows[0].VLAN, Page: 1, PageSize: 200})
	if err != nil {
		return nil, err
	}
	alerts, err := s.QueryAlerts(ctx, AlertFilter{CommunityID: communityID, probeDB: db, flowVLAN: &rows[0].VLAN, Page: 1, PageSize: 200})
	if err != nil {
		return nil, err
	}
	flow.AlertCount = alerts.Total
	return &FlowDetail{Flow: flow, Protocols: protos.Items, ProtocolsTotal: protos.Total, Alerts: alerts.Items}, nil
}

// QueryProtocols searches the per-protocol log tables. Each row's
// non-common columns are returned as Fields.
func (s *ClickHouseStore) QueryProtocols(ctx context.Context, f ProtocolFilter) (PageResult[ProtocolLog], error) {
	page, pageSize := normalizePage(f.Page, f.PageSize)
	union, params, err := s.protocolUnion(f)
	if err != nil || union == "" {
		return PageResult[ProtocolLog]{Items: []ProtocolLog{}, Page: page, PageSize: pageSize}, err
	}
	total, err := s.count(ctx, "SELECT count() AS total FROM ("+union+")", params)
	if err != nil {
		return PageResult[ProtocolLog]{}, err
	}
	params["limit"] = strconv.Itoa(pageSize)
	params["offset"] = strconv.Itoa(pageOffset(page, pageSize))
	var raw []chProtocolRow
	err = s.queryRows(ctx, `SELECT hex(cityHash64(protocol, ts, community_id, fields`+s.probeColumn()+`)) AS id, protocol,
	toUnixTimestamp64Nano(ts) AS ts_ns, community_id, transport,
	toString(src_ip) AS src_addr, src_port, toString(dst_ip) AS dst_addr, dst_port, fields`+s.probeColumn()+`
FROM (`+union+`)
ORDER BY ts DESC
LIMIT {limit:UInt32} OFFSET {offset:UInt64}
FORMAT JSONEachRow`, params, &raw)
	if err != nil {
		return PageResult[ProtocolLog]{}, err
	}
	items := make([]ProtocolLog, len(raw))
	for i, r := range raw {
		items[i] = r.toProtocolLog(s.schema.ProbePrefix)
	}
	return PageResult[ProtocolLog]{Items: items, Total: total, Page: page, PageSize: pageSize}, nil
}

// QueryRequests counts the HTTP requests of one client on this probe. Fleet
// tables are refused: several probes can see the same request.
func (s *ClickHouseStore) QueryRequests(ctx context.Context, f RequestFilter) (RequestTotals, error) {
	var out RequestTotals
	if s.schema.ProbePrefix != "" {
		return out, fmt.Errorf("%w: request totals are per probe", ErrInvalidQuery)
	}
	var w where
	w.time(f.StartNs, f.EndNs)
	if err := w.ip("true", "client", f.Client); err != nil {
		return out, err
	}
	from := "src_ip = {client:IPv6}"
	if len(f.Proxies) > 0 {
		client, _ := netip.ParseAddr(f.Client)
		w.add("true", "forwarded_for", client.Unmap().WithZone("").String())
		var proxies []string
		for i, p := range f.Proxies {
			name := "proxy" + strconv.Itoa(i)
			if err := w.ip("true", name, p); err != nil {
				return out, err
			}
			proxies = append(proxies, "{"+name+":IPv6}")
		}
		from += " OR (forwarded_for = {forwarded_for:String} AND src_ip IN (" + strings.Join(proxies, ", ") + "))"
	}
	w.conds = append(w.conds, "("+from+")")
	cond, params, err := w.build()
	if err != nil {
		return out, err
	}
	var rows []struct {
		Direct   uint8     `json:"direct"`
		Requests flexInt64 `json:"requests"`
		Paths    flexInt64 `json:"paths"`
		Sites    flexInt64 `json:"sites"`
		Status2  flexInt64 `json:"s2"`
		Status3  flexInt64 `json:"s3"`
		Status4  flexInt64 `json:"s4"`
		Status5  flexInt64 `json:"s5"`
		First    flexInt64 `json:"first"`
		Last     flexInt64 `json:"last"`
	}
	// uniq is exact up to 65536 values and bounded in memory above that.
	err = s.queryRows(ctx, `SELECT src_ip = {client:IPv6} AS direct, count() AS requests,
	uniqIf(cutQueryStringAndFragment(uri), uri != '') AS paths, uniqIf(lower(host), host != '') AS sites,
	countIf(intDiv(status_code, 100) = 2) AS s2, countIf(intDiv(status_code, 100) = 3) AS s3,
	countIf(intDiv(status_code, 100) = 4) AS s4, countIf(intDiv(status_code, 100) = 5) AS s5,
	toUnixTimestamp64Nano(min(ts)) AS first, toUnixTimestamp64Nano(max(ts)) AS last
FROM `+s.schema.table("http")+" "+cond+`
GROUP BY direct
FORMAT JSONEachRow`, params, &rows)
	for _, r := range rows {
		c := RequestCount{int64(r.Requests), int64(r.Paths), int64(r.Sites), int64(r.Status2), int64(r.Status3), int64(r.Status4), int64(r.Status5), int64(r.First), int64(r.Last)}
		if r.Direct == 1 {
			out.Direct = c
		} else {
			out.Forwarded = c
		}
	}
	return out, err
}

// protocolUnion selects the common columns plus a JSON object of the
// table's own columns from every matching table. It is "" when the
// protocol filter names no table.
func (s *ClickHouseStore) protocolUnion(f ProtocolFilter) (string, map[string]string, error) {
	where, params, err := buildProtocolWhere(f)
	if err != nil {
		return "", nil, err
	}
	var parts []string
	for _, t := range protocolTables {
		label, except, cond := "'"+t+"'", "", where
		other := f.Protocol != "" && !strings.EqualFold(f.Protocol, t)
		switch {
		case labeledTables[t]:
			label, except = "protocol", ", protocol"
			if other {
				cond = "WHERE "
				if where != "" {
					cond = where + " AND "
				}
				cond += "lower(protocol) = lower({protocol:String})"
				params["protocol"] = f.Protocol
			}
		case other:
			continue
		}
		parts = append(parts, fmt.Sprintf("SELECT %s AS protocol, ts, community_id, transport, src_ip, src_port, dst_ip, dst_port, "+
			"formatRowNoNewline('JSONEachRow', * EXCEPT (ts, community_id, transport, src_ip, src_port, dst_ip, dst_port%s)) AS fields%s FROM %s %s",
			label, except, s.probeColumn(), s.schema.table(t), cond))
	}
	return strings.Join(parts, "\nUNION ALL\n"), params, nil
}

// QueryAlerts queries detection alerts with severity breakdown.
func (s *ClickHouseStore) QueryAlerts(ctx context.Context, f AlertFilter) (AlertPageResult, error) {
	page, pageSize := normalizePage(f.Page, f.PageSize)
	alerts := s.schema.table(s.schema.AlertsTable)
	where, params, err := buildAlertWhere(f)
	if err != nil {
		return AlertPageResult{}, err
	}
	total, err := s.count(ctx, "SELECT count() AS total FROM "+alerts+" "+where, params)
	if err != nil {
		return AlertPageResult{}, err
	}

	// The breakdown ignores the severity filter so the UI can show every bucket.
	sevFilter := f
	sevFilter.Severity = ""
	sevWhere, sevParams, _ := buildAlertWhere(sevFilter)
	var sevRows []struct {
		Severity uint8     `json:"sev"`
		Count    flexInt64 `json:"cnt"`
	}
	if err := s.queryRows(ctx, "SELECT least(severity, 3) AS sev, count() AS cnt FROM "+alerts+" "+sevWhere+" GROUP BY sev FORMAT JSONEachRow", sevParams, &sevRows); err != nil {
		return AlertPageResult{}, err
	}
	sevCounts := emptySeverityCounts()
	for _, r := range sevRows {
		sevCounts[severityName(r.Severity)] += int(r.Count)
	}

	params["limit"] = strconv.Itoa(pageSize)
	params["offset"] = strconv.Itoa(pageOffset(page, pageSize))
	var raw []chAlertRow
	// A timestamp burst may span pages. Keep the order of distinct
	// alert identities stable when the caller cannot bisect further.
	order := "ts DESC"
	if f.StartNs > 0 && f.StartNs == f.EndNs {
		order += ", id, src_addr, dst_addr, transport"
	}
	err = s.queryRows(ctx, `SELECT hex(cityHash64(ts, community_id, source, type, signature_id, signature, src_port, dst_port, detail`+s.probeColumn()+`)) AS id,
	toUnixTimestamp64Nano(ts) AS ts_ns, community_id, source, type, signature_id, signature, category, severity,
	transport, toString(src_ip) AS src_addr, src_port, toString(dst_ip) AS dst_addr, dst_port, app_proto, action, detail,
	JSONExtractString(`+alertJSON+`, 'forwarded_for') AS xff, JSONExtractString(`+alertJSON+`, 'encapsulation') AS encap`+s.probeColumn()+`
FROM `+alerts+` `+where+`
ORDER BY `+order+`
LIMIT {limit:UInt32} OFFSET {offset:UInt64}
FORMAT JSONEachRow`, params, &raw)
	if err != nil {
		return AlertPageResult{}, err
	}
	items := make([]Alert, len(raw))
	for i, r := range raw {
		items[i] = r.toAlert(s.schema.ProbePrefix)
	}
	return AlertPageResult{
		PageResult:     PageResult[Alert]{Items: items, Total: total, Page: page, PageSize: pageSize},
		SeverityCounts: sevCounts,
	}, nil
}

// protocolExpr labels a flow with its application protocol, or its transport
// while that is unknown.
const protocolExpr = "if(app_proto = '', transport, app_proto)"

// QueryOverview aggregates the closed flows that started in the window and
// its alerts. Live rates (bps, pps, drops, active flows) come from the
// StatsProvider; the timeline spreads each flow's bytes over its first-seen
// bucket.
func (s *ClickHouseStore) QueryOverview(ctx context.Context, window time.Duration) (Overview, error) {
	if window <= 0 {
		window = time.Hour
	}
	now := time.Now().UTC()
	startNs := now.Add(-window).UnixNano()
	step := max(int64(window/time.Second)/60, 1)
	conn := s.schema.table(s.schema.ConnTable)
	params := map[string]string{"start_ns": strconv.FormatInt(startNs, 10)}

	var points []struct {
		TsNs    flexInt64  `json:"ts_ns"`
		Bytes   flexUint64 `json:"bytes"`
		Packets flexUint64 `json:"packets"`
		Flows   flexUint64 `json:"flows"`
	}
	err := s.queryRows(ctx, fmt.Sprintf(`SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL %d SECOND)) * 1000000000 AS ts_ns,
	sum(orig_bytes + resp_bytes) AS bytes, sum(orig_pkts + resp_pkts) AS packets, count() AS flows
FROM %s WHERE ts >= fromUnixTimestamp64Nano({start_ns:Int64})
GROUP BY ts_ns ORDER BY ts_ns FORMAT JSONEachRow`, step, conn), params, &points)
	if err != nil {
		return Overview{}, err
	}
	metrics := LiveMetrics{AlertsBySeverity: emptySeverityCounts()}
	timeline := make([]TimelinePoint, len(points))
	for i, p := range points {
		timeline[i] = TimelinePoint{
			TimestampNs: int64(p.TsNs),
			BPS:         float64(p.Bytes) * 8 / float64(step),
			PPS:         float64(p.Packets) / float64(step),
		}
		metrics.TotalFlows += uint64(p.Flows)
	}

	var protoRows []struct {
		Protocol string     `json:"protocol"`
		Flows    flexUint64 `json:"flows"`
		Bytes    flexUint64 `json:"bytes"`
		Packets  flexUint64 `json:"packets"`
	}
	err = s.queryRows(ctx, `SELECT `+protocolExpr+` AS protocol, count() AS flows,
	sum(orig_bytes + resp_bytes) AS bytes, sum(orig_pkts + resp_pkts) AS packets
FROM `+conn+` WHERE ts >= fromUnixTimestamp64Nano({start_ns:Int64})
GROUP BY protocol ORDER BY bytes DESC LIMIT 12 FORMAT JSONEachRow`, params, &protoRows)
	if err != nil {
		return Overview{}, err
	}
	protocols := make([]ProtocolStat, len(protoRows))
	for i, r := range protoRows {
		protocols[i] = ProtocolStat{Protocol: r.Protocol, Flows: uint64(r.Flows), Bytes: uint64(r.Bytes), Packets: uint64(r.Packets)}
	}

	alerts, err := s.QueryAlerts(ctx, AlertFilter{StartNs: startNs, Page: 1, PageSize: 8})
	if err != nil {
		return Overview{}, err
	}
	metrics.AlertsTotal = alerts.Total
	metrics.AlertsBySeverity = alerts.SeverityCounts

	top, err := s.QueryFlows(ctx, FlowFilter{startedNs: startNs, SortBy: "bytes", SortOrder: "desc", Page: 1, PageSize: 6})
	if err != nil {
		return Overview{}, err
	}
	return Overview{
		Window:        window.String(),
		GeneratedAtNs: now.UnixNano(),
		Metrics:       metrics,
		Timeline:      timeline,
		Protocols:     protocols,
		RecentAlerts:  alerts.Items,
		TopFlows:      top.Items,
	}, nil
}

func (s *ClickHouseStore) count(ctx context.Context, sql string, params map[string]string) (int, error) {
	var rows []struct {
		Total flexInt64 `json:"total"`
	}
	if err := s.queryRows(ctx, sql+" FORMAT JSONEachRow", params, &rows); err != nil || len(rows) == 0 {
		return 0, err
	}
	return int(rows[0].Total), nil
}

// conn columns as Flow fields. IPv6 columns are renamed so filters on
// src_ip/dst_ip still see the column, not the string alias.
const (
	lastSeenExpr = "(toUnixTimestamp64Nano(ts) + duration_ns)"
	connColumns  = `community_id, transport, toString(src_ip) AS src_addr, toString(dst_ip) AS dst_addr, src_port, dst_port, vlan,
	toUnixTimestamp64Nano(ts) AS first_seen_ns, ` + lastSeenExpr + ` AS last_seen_ns,
	orig_pkts, resp_pkts, orig_bytes, resp_bytes, orig_flags, resp_flags, close_reason, app_proto`
)

func (s *ClickHouseStore) connColumns() string {
	return connColumns + s.probeColumn()
}

// probeColumn selects the database of a fleet row, which names its probe.
func (s *ClickHouseStore) probeColumn() string {
	if s.schema.ProbePrefix == "" {
		return ""
	}
	return ", _database"
}

// alertJSON is an alerts row as JSON, for columns that a fleet table may
// lack, see where.vlan.
const alertJSON = "formatRowNoNewline('JSONEachRow', *)"

// outermostVLAN is the condition of where.vlan in Go: the outermost VLAN ID
// of an encapsulation, 0 when untagged, nil when none is recorded.
func outermostVLAN(encap string) *uint16 {
	if encap == "" {
		return nil
	}
	var id uint16
	if rest, ok := strings.CutPrefix(encap, "/vlan:"); ok {
		rest, _, _ = strings.Cut(rest, "/")
		v, _ := strconv.ParseUint(rest, 10, 16)
		id = uint16(v)
	}
	return &id
}

// where collects AND-ed conditions with their parameters.
type where struct {
	conds  []string
	params map[string]string
}

func (w *where) add(cond, name, value string) {
	w.conds = append(w.conds, cond)
	if w.params == nil {
		w.params = map[string]string{}
	}
	w.params[name] = value
}

func (w *where) probe(db string) {
	if db != "" {
		w.add("_database = {probe_db:String}", "probe_db", db)
	}
}

// vlan keeps rows whose outermost VLAN is id (0: untagged) or that have no
// recorded encapsulation. row is the row as JSON: unlike a column reference
// it also works on fleet tables of probes that do not have the column yet.
func (w *where) vlan(row string, id *uint16) {
	if id != nil {
		encap := "JSONExtractString(" + row + ", 'encapsulation')"
		w.add("("+encap+" = '' OR toUInt16OrZero(extract("+encap+", '^/vlan:([0-9]+)')) = {vlan:UInt16})",
			"vlan", strconv.Itoa(int(*id)))
	}
}

// ip adds an endpoint condition; addresses are matched as stored (IPv6,
// IPv4 mapped).
func (w *where) ip(cond, name, value string) error {
	a, err := netip.ParseAddr(value)
	if err != nil {
		return fmt.Errorf("%w: %s %q", ErrInvalidQuery, name, value)
	}
	w.add(cond, name, netip.AddrFrom16(a.As16()).String())
	return nil
}

func (w *where) time(start, end int64) {
	if start > 0 {
		w.add("ts >= fromUnixTimestamp64Nano({start_ns:Int64})", "start_ns", strconv.FormatInt(start, 10))
	}
	if end > 0 {
		w.add("ts <= fromUnixTimestamp64Nano({end_ns:Int64})", "end_ns", strconv.FormatInt(end, 10))
	}
}

func (w *where) build() (string, map[string]string, error) {
	if w.params == nil {
		w.params = map[string]string{}
	}
	if len(w.conds) == 0 {
		return "", w.params, nil
	}
	return "WHERE " + strings.Join(w.conds, " AND "), w.params, nil
}

func buildFlowWhere(f FlowFilter) (string, map[string]string, error) {
	var w where
	if f.startedNs > 0 {
		w.add("ts >= fromUnixTimestamp64Nano({started_ns:Int64})", "started_ns", strconv.FormatInt(f.startedNs, 10))
	}
	if f.StartNs > 0 {
		w.add(lastSeenExpr+" >= {start_ns:Int64}", "start_ns", strconv.FormatInt(f.StartNs, 10))
	}
	if f.EndNs > 0 {
		w.add("ts <= fromUnixTimestamp64Nano({end_ns:Int64})", "end_ns", strconv.FormatInt(f.EndNs, 10))
	}
	if err := endpoints(&w, f.IP, f.SrcIP, f.DstIP); err != nil {
		return "", nil, err
	}
	if f.Port > 0 {
		w.add("(src_port = {port:UInt16} OR dst_port = {port:UInt16})", "port", strconv.Itoa(int(f.Port)))
	}
	if f.SrcPort > 0 {
		w.add("src_port = {src_port:UInt16}", "src_port", strconv.Itoa(int(f.SrcPort)))
	}
	if f.DstPort > 0 {
		w.add("dst_port = {dst_port:UInt16}", "dst_port", strconv.Itoa(int(f.DstPort)))
	}
	if f.Protocol != "" {
		w.add("lower("+protocolExpr+") = lower({protocol:String})", "protocol", f.Protocol)
	}
	if f.Transport != "" {
		if ts := transportMatches(f.Transport); len(ts) == 1 {
			w.add("lower(transport) = lower({transport:String})", "transport", ts[0])
		} else {
			w.add("(lower(transport) = lower({transport:String}) OR lower(transport) = lower({transport_alt:String}))", "transport", ts[0])
			w.params["transport_alt"] = ts[1]
		}
	}
	if f.CommunityID != "" {
		w.add("community_id = {cid:String}", "cid", f.CommunityID)
	}
	if f.Query != "" {
		w.add("(positionCaseInsensitive(toString(src_ip), {q:String}) > 0 OR positionCaseInsensitive(toString(dst_ip), {q:String}) > 0 OR positionCaseInsensitive(community_id, {q:String}) > 0 OR positionCaseInsensitive(app_proto, {q:String}) > 0)", "q", f.Query)
	}
	return w.build()
}

// transportMatches returns the stored conn.transport values matching a query
// filter, normalizing aliases and retaining pre-upgrade numeric names.
func transportMatches(transport string) []string {
	t := pipeline.CanonicalTransport(transport)
	switch t {
	case "icmp6":
		return []string{"icmp6", "icmpv6"}
	case "rsvp":
		return []string{"rsvp", "46"}
	case "pim":
		return []string{"pim", "103"}
	case "l2tp":
		return []string{"l2tp", "115"}
	default:
		return []string{t}
	}
}

func endpoints(w *where, ip, src, dst string) error {
	if ip != "" {
		if err := w.ip("(src_ip = {ip:IPv6} OR dst_ip = {ip:IPv6})", "ip", ip); err != nil {
			return err
		}
	}
	if src != "" {
		if err := w.ip("src_ip = {src_ip:IPv6}", "src_ip", src); err != nil {
			return err
		}
	}
	if dst != "" {
		return w.ip("dst_ip = {dst_ip:IPv6}", "dst_ip", dst)
	}
	return nil
}

func buildProtocolWhere(f ProtocolFilter) (string, map[string]string, error) {
	var w where
	w.time(f.StartNs, f.EndNs)
	w.probe(f.probeDB)
	w.vlan("fields", f.flowVLAN)
	if f.CommunityID != "" {
		w.add("community_id = {cid:String}", "cid", f.CommunityID)
	}
	if err := endpoints(&w, f.IP, "", ""); err != nil {
		return "", nil, err
	}
	if f.Query != "" {
		w.add("(positionCaseInsensitive(fields, {q:String}) > 0 OR positionCaseInsensitive(community_id, {q:String}) > 0)", "q", f.Query)
	}
	return w.build()
}

func buildAlertWhere(f AlertFilter) (string, map[string]string, error) {
	var w where
	w.time(f.StartNs, f.EndNs)
	w.probe(f.probeDB)
	w.vlan(alertJSON, f.flowVLAN)
	if f.Severity != "" {
		n := severityNum(f.Severity)
		if n == 0 {
			return "", nil, fmt.Errorf("%w: severity %q", ErrInvalidQuery, f.Severity)
		}
		w.add("least(greatest(severity, 1), 3) = {severity:UInt8}", "severity", strconv.Itoa(int(n)))
	}
	if f.CommunityID != "" {
		w.add("community_id = {cid:String}", "cid", f.CommunityID)
	}
	if err := endpoints(&w, f.IP, "", ""); err != nil {
		return "", nil, err
	}
	if f.Source != "" {
		w.add("lower(source) = lower({source:String})", "source", f.Source)
	}
	if f.Category != "" {
		w.add("lower(category) = lower({category:String})", "category", f.Category)
	}
	if f.Query != "" {
		w.add("(positionCaseInsensitive(signature, {q:String}) > 0 OR positionCaseInsensitive(category, {q:String}) > 0 OR positionCaseInsensitive(detail, {q:String}) > 0 OR positionCaseInsensitive(toString(src_ip), {q:String}) > 0 OR positionCaseInsensitive(toString(dst_ip), {q:String}) > 0 OR positionCaseInsensitive(community_id, {q:String}) > 0)", "q", f.Query)
	}
	return w.build()
}

func flowOrderClause(sortBy, order string) string {
	dir := "DESC"
	if strings.EqualFold(order, "asc") {
		dir = "ASC"
	}
	switch strings.ToLower(sortBy) {
	case "first_seen":
		return "ts " + dir
	case "bytes":
		return "(orig_bytes + resp_bytes) " + dir
	case "packets":
		return "(orig_pkts + resp_pkts) " + dir
	default:
		return lastSeenExpr + " " + dir
	}
}

// hostIP turns a stored IPv6 column back into the address as captured:
// IPv4 unmapped, "::" (no address) empty.
func hostIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsUnspecified() {
		return ""
	}
	return a.Unmap().String()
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
	ProbeDB     string     `json:"_database"`
	CommunityID string     `json:"community_id"`
	Transport   string     `json:"transport"`
	SrcIP       string     `json:"src_addr"`
	DstIP       string     `json:"dst_addr"`
	SrcPort     uint16     `json:"src_port"`
	DstPort     uint16     `json:"dst_port"`
	VLAN        uint16     `json:"vlan"`
	FirstSeenNs flexInt64  `json:"first_seen_ns"`
	LastSeenNs  flexInt64  `json:"last_seen_ns"`
	OrigPkts    flexUint64 `json:"orig_pkts"`
	RespPkts    flexUint64 `json:"resp_pkts"`
	OrigBytes   flexUint64 `json:"orig_bytes"`
	RespBytes   flexUint64 `json:"resp_bytes"`
	OrigFlags   uint8      `json:"orig_flags"`
	RespFlags   uint8      `json:"resp_flags"`
	CloseReason string     `json:"close_reason"`
	AppProto    string     `json:"app_proto"`
}

func (r chFlowRow) toFlow(prefix string) Flow {
	return Flow{
		Probe:               strings.TrimPrefix(r.ProbeDB, prefix),
		CommunityID:         r.CommunityID,
		Transport:           r.Transport,
		SrcIP:               hostIP(r.SrcIP),
		DstIP:               hostIP(r.DstIP),
		SrcPort:             r.SrcPort,
		DstPort:             r.DstPort,
		VLAN:                r.VLAN,
		FirstSeenNs:         int64(r.FirstSeenNs),
		LastSeenNs:          int64(r.LastSeenNs),
		DurationNs:          int64(r.LastSeenNs) - int64(r.FirstSeenNs),
		PacketsC2S:          uint64(r.OrigPkts),
		PacketsS2C:          uint64(r.RespPkts),
		TotalPackets:        uint64(r.OrigPkts) + uint64(r.RespPkts),
		BytesC2S:            uint64(r.OrigBytes),
		BytesS2C:            uint64(r.RespBytes),
		TotalBytes:          uint64(r.OrigBytes) + uint64(r.RespBytes),
		TCPFlagsC2S:         r.OrigFlags,
		TCPFlagsS2C:         r.RespFlags,
		CloseReason:         r.CloseReason,
		ApplicationProtocol: r.AppProto,
	}
}

type chProtocolRow struct {
	ProbeDB     string          `json:"_database"`
	ID          string          `json:"id"`
	Protocol    string          `json:"protocol"`
	TimestampNs flexInt64       `json:"ts_ns"`
	CommunityID string          `json:"community_id"`
	Transport   string          `json:"transport"`
	SrcIP       string          `json:"src_addr"`
	SrcPort     uint16          `json:"src_port"`
	DstIP       string          `json:"dst_addr"`
	DstPort     uint16          `json:"dst_port"`
	FieldsJSON  json.RawMessage `json:"fields"`
}

func (r chProtocolRow) toProtocolLog(prefix string) ProtocolLog {
	fields := parseJSONMap(r.FieldsJSON)
	encap, _ := fields["encapsulation"].(string)
	return ProtocolLog{
		ID:          r.ID,
		Probe:       strings.TrimPrefix(r.ProbeDB, prefix),
		VLAN:        outermostVLAN(encap),
		TimestampNs: int64(r.TimestampNs),
		CommunityID: r.CommunityID,
		Protocol:    r.Protocol,
		Transport:   r.Transport,
		SrcIP:       hostIP(r.SrcIP),
		SrcPort:     r.SrcPort,
		DstIP:       hostIP(r.DstIP),
		DstPort:     r.DstPort,
		Summary:     summarize(r.Protocol, fields),
		Fields:      fields,
	}
}

type chAlertRow struct {
	ProbeDB     string     `json:"_database"`
	Encap       string     `json:"encap"`
	ID          string     `json:"id"`
	TimestampNs flexInt64  `json:"ts_ns"`
	CommunityID string     `json:"community_id"`
	Source      string     `json:"source"`
	Type        string     `json:"type"`
	SignatureID flexUint64 `json:"signature_id"`
	Signature   string     `json:"signature"`
	Category    string     `json:"category"`
	Severity    uint8      `json:"severity"`
	Transport   string     `json:"transport"`
	SrcIP       string     `json:"src_addr"`
	SrcPort     uint16     `json:"src_port"`
	DstIP       string     `json:"dst_addr"`
	DstPort     uint16     `json:"dst_port"`
	AppProto    string     `json:"app_proto"`
	Action      string     `json:"action"`
	Detail      string     `json:"detail"`
	XFF         string     `json:"xff"`
}

func (r chAlertRow) toAlert(prefix string) Alert {
	return Alert{
		ID:          r.ID,
		Probe:       strings.TrimPrefix(r.ProbeDB, prefix),
		VLAN:        outermostVLAN(r.Encap),
		TimestampNs: int64(r.TimestampNs),
		CommunityID: r.CommunityID,
		Source:      r.Source,
		Type:        r.Type,
		SignatureID: uint64(r.SignatureID),
		Signature:   r.Signature,
		Category:    r.Category,
		Severity:    severityName(r.Severity),
		SeverityNum: r.Severity,
		Transport:   r.Transport,
		SrcIP:       hostIP(r.SrcIP),
		SrcPort:     r.SrcPort,
		DstIP:       hostIP(r.DstIP),
		DstPort:     r.DstPort,
		AppProto:    r.AppProto,
		Action:      r.Action,
		Detail:      r.Detail,
		XFF:         r.XFF,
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
