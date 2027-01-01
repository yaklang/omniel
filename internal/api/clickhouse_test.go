package api

import (
	"context"
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
	"github.com/yaklang/shark"
)

// Set OMNIEL_CLICKHOUSE (native host:port) and OMNIEL_CLICKHOUSE_HTTP
// (http://host:port) to run against tables written by the sink.
func TestClickHouseStoreRealTables(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := "omniel_test_api"
	sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: db, ProtocolEventsPerSec: 10})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if conn, err := ch.Open(&ch.Options{Addr: []string{native}}); err == nil {
			conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
			conn.Close()
		}
	})

	now := time.Now().UTC()
	cid := "1:Sn7PCqJ+A7jFwVox49YIJjZDaZ8="
	f, err := os.Open("../schema/testdata/tls13-sni.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := shark.Analyze(ctx, f, func(e *shark.Event) error {
		e.Timestamp = now.Add(-time.Minute) // keep the row inside the overview window
		return sink.WriteEvent(0, e)
	}); err != nil {
		t.Fatal(err)
	}
	flow := &pipeline.FlowRecord{
		CommunityID: cid, Transport: "tcp", SrcIP: "127.0.0.1", DstIP: "127.0.0.1", SrcPort: 59262, DstPort: 18443,
		FirstSeenNs: now.Add(-time.Minute).UnixNano(), LastSeenNs: now.Add(-50 * time.Second).UnixNano(),
		Packets: [2]uint64{10, 8}, Bytes: [2]uint64{900, 3000}, CloseReason: "fin", ApplicationProtocol: "tls",
	}
	must(t, sink.WriteFlow(0, flow))
	must(t, sink.WriteAlert(&detect.Alert{
		TsNs: flow.LastSeenNs, CommunityID: cid, Source: detect.SourceRule, Type: detect.TypeAlert, SignatureID: 9100003,
		Signature: "OMNIEL TLS ClientHello on non-standard port", Category: "Suspicious encrypted channel", Severity: detect.SeverityLow,
		Transport: "tcp", SrcIP: "127.0.0.1", SrcPort: 59262, DstIP: "127.0.0.1", DstPort: 18443, AppProto: "tls", Detail: "port 18443",
		XFF: "203.0.113.7",
	}))
	// One mDNS response (local_names) and one STP BPDU (protocol_events).
	must(t, sink.WriteEvent(0, &shark.Event{
		Protocol: "mdns", Status: "decoded", Transport: "udp", Source: "172.16.1.38:5353", Destination: "224.0.0.251:5353", Timestamp: now.Add(-time.Minute),
		Session: map[string]any{"DNS": map[string]any{"Response": true, "Answers": []map[string]any{{"Name": "38.1.16.172.in-addr.arpa", "Type": uint16(12), "Target": "host.local"}}}},
	}))
	must(t, sink.WriteEvent(0, &shark.Event{
		Protocol: "stp", Status: "decoded", Transport: "ethernet", Source: "fe:54:00:b9:4c:39", Destination: "01:80:c2:00:00:00", Timestamp: now.Add(-time.Minute),
		Summary: "STP Configuration", Session: map[string]any{"Root MAC": "52:54:00:2f:9e:49"},
	}))
	must(t, sink.WriteAlert(&detect.Alert{TsNs: flow.LastSeenNs, Source: detect.SourceSuricata, Type: detect.TypeAnomaly, Signature: "decoder.ipv4.trunc_pkt", Severity: 3}))
	must(t, sink.Close())

	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: endpoint, Schema: ClickHouseSchema{Database: db}})
	if err != nil {
		t.Fatal(err)
	}
	flows, err := store.QueryFlows(ctx, FlowFilter{IP: "127.0.0.1", Port: 18443, Protocol: "tls", StartNs: flow.FirstSeenNs, Page: 1, PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if flows.Total != 1 || flows.Items[0].Probe != "" || flows.Items[0].SrcIP != "127.0.0.1" || flows.Items[0].TotalBytes != 3900 ||
		flows.Items[0].LastSeenNs != flow.LastSeenNs || flows.Items[0].DurationNs != 10e9 {
		t.Fatalf("flows %+v", flows)
	}

	detail, err := store.GetFlow(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.Protocols) != 1 || detail.Protocols[0].Protocol != "tls" || detail.Protocols[0].Fields["sni"] != "omniel.test" ||
		detail.Protocols[0].Summary == "" || detail.Protocols[0].ID == "" || detail.Protocols[0].DstIP != "127.0.0.1" {
		t.Fatalf("protocols %+v", detail.Protocols)
	}
	if detail.Flow.Probe != "" || detail.Flow.AlertCount != 1 || detail.Alerts[0].Detail != "port 18443" || detail.Alerts[0].XFF != "203.0.113.7" || detail.Alerts[0].Severity != SeverityLow {
		t.Fatalf("alerts %+v", detail.Alerts)
	}
	if _, err := store.GetFlow(ctx, "1:missing"); err != ErrNotFound {
		t.Fatalf("missing flow: %v", err)
	}

	if past, err := store.QueryFlows(ctx, FlowFilter{Page: math.MaxInt, PageSize: 200}); err != nil || past.Total != 1 || len(past.Items) != 0 {
		t.Fatalf("page past the end: %+v, %v", past, err)
	}
	protos, err := store.QueryProtocols(ctx, ProtocolFilter{Protocol: "tls", Query: "t13d3112h2", Page: 1, PageSize: 10})
	if err != nil || protos.Total != 1 {
		t.Fatalf("protocol search %+v %v", protos, err)
	}
	if none, err := store.QueryProtocols(ctx, ProtocolFilter{Protocol: "nosuch", Page: 1, PageSize: 10}); err != nil || none.Total != 0 {
		t.Fatalf("unknown protocol %+v %v", none, err)
	}
	// Rows of tables with a protocol column are labeled and filtered by it.
	for filter, want := range map[string]string{"mdns": "mdns", "local_names": "mdns", "stp": "stp", "protocol_events": "stp"} {
		got, err := store.QueryProtocols(ctx, ProtocolFilter{Protocol: filter, Page: 1, PageSize: 10})
		if err != nil || got.Total != 1 || got.Items[0].Protocol != want || got.Items[0].Summary == "" {
			t.Fatalf("protocol %s: %+v %v", filter, got, err)
		}
	}
	if all, err := store.QueryProtocols(ctx, ProtocolFilter{Page: 1, PageSize: 10}); err != nil || all.Total != 3 {
		t.Fatalf("all protocols %+v %v", all, err)
	}
	if got, err := store.QueryProtocols(ctx, ProtocolFilter{Query: "52:54:00:2f", Page: 1, PageSize: 10}); err != nil || got.Total != 1 ||
		got.Items[0].Fields["attrs"].(map[string]any)["src"] != "fe:54:00:b9:4c:39" {
		t.Fatalf("protocol_events search %+v %v", got, err)
	}

	alerts, err := store.QueryAlerts(ctx, AlertFilter{Severity: "low", Page: 1, PageSize: 10})
	if err != nil || alerts.Total != 2 || alerts.SeverityCounts[SeverityLow] != 2 {
		t.Fatalf("alerts %+v %v", alerts, err)
	}
	if _, err := store.QueryAlerts(ctx, AlertFilter{IP: "not-an-ip"}); err == nil {
		t.Fatal("invalid ip accepted")
	}

	ov, err := store.QueryOverview(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Metrics.TotalFlows != 1 || ov.Metrics.AlertsTotal != 2 || len(ov.Timeline) != 1 || ov.Timeline[0].BPS == 0 ||
		len(ov.Protocols) != 1 || ov.Protocols[0].Protocol != "tls" || len(ov.TopFlows) != 1 {
		t.Fatalf("overview %+v", ov)
	}
}

// Requests a proxy forwarded count for the client it names, and only if the
// proxy is one of those asked for.
func TestClickHouseRequestTotals(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := "omniel_test_requests"
	sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: db})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if conn, err := ch.Open(&ch.Options{Addr: []string{native}}); err == nil {
			conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
			conn.Close()
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	id := uint64(0)
	request := func(src, host, uri, status, client string, ago time.Duration) {
		id++
		headers := []any{"Host: " + host}
		if client != "" {
			headers = append(headers, "X-Forwarded-For: 198.51.100.99, "+client)
		}
		message := func(half string, m map[string]any) map[string]any {
			return map[string]any{"Message": map[string]any{half: m}}
		}
		must(t, sink.WriteEvent(0, &shark.Event{Protocol: "http", Status: "decoded", Transport: "tcp", Source: src + ":40000", Destination: "192.0.2.80:80", Timestamp: now.Add(-ago), TransactionID: id,
			Fields: message("HTTP Request", map[string]any{"FirstLine": map[string]any{"Method": "GET", "Path": uri, "Version": "HTTP/1.1"}, "Headers": headers})}))
		must(t, sink.WriteEvent(0, &shark.Event{Protocol: "http", Status: "decoded", Transport: "tcp", Source: "192.0.2.80:80", Destination: src + ":40000", Timestamp: now.Add(-ago), TransactionID: id, ResponseTo: id, Direction: 1,
			Fields: message("HTTP Response", map[string]any{"FirstLine": map[string]any{"Status": status, "Version": "HTTP/1.1"}})}))
	}
	request("192.0.2.1", "a.example", "/one?x=1", "404", "203.0.113.7", 3*time.Minute)
	request("192.0.2.1", "A.example", "/one?x=2", "403", "203.0.113.7", 2*time.Minute)
	request("192.0.2.1", "b.example", "/two", "200", "203.0.113.7", time.Minute)
	request("192.0.2.1", "b.example", "/other-client", "200", "203.0.113.8", time.Minute)
	request("192.0.2.1", "b.example", "/too-old", "200", "203.0.113.7", 2*time.Hour)
	request("192.0.2.66", "b.example", "/not-the-proxy", "500", "203.0.113.7", time.Minute)
	request("203.0.113.7", "a.example", "/one", "308", "", time.Minute)
	must(t, sink.Close())

	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: endpoint, Schema: ClickHouseSchema{Database: db}})
	if err != nil {
		t.Fatal(err)
	}
	f := RequestFilter{StartNs: now.Add(-time.Hour).UnixNano(), EndNs: now.UnixNano(), Client: "203.0.113.7"}
	minute := now.Add(-time.Minute).UnixNano()
	direct := RequestCount{Requests: 1, Paths: 1, Sites: 1, Status3: 1, FirstNs: minute, LastNs: minute}
	if got, err := store.QueryRequests(ctx, f); err != nil || got != (RequestTotals{Direct: direct}) {
		t.Fatalf("direct %+v %v", got, err)
	}
	f.Proxies = []string{"192.0.2.1", "192.0.2.2"}
	want := RequestTotals{Direct: direct, Forwarded: RequestCount{Requests: 3, Paths: 2, Sites: 2, Status2: 1, Status4: 2, FirstNs: now.Add(-3 * time.Minute).UnixNano(), LastNs: minute}}
	if got, err := store.QueryRequests(ctx, f); err != nil || got != want {
		t.Fatalf("got %+v %v, want %+v", got, err, want)
	}
	if got, err := store.QueryRequests(ctx, RequestFilter{StartNs: f.StartNs, EndNs: f.EndNs, Client: "2001:db8::1", Proxies: f.Proxies}); err != nil || got != (RequestTotals{}) {
		t.Fatalf("nobody: %+v %v", got, err)
	}
	fleet, _ := NewClickHouseStore(ClickHouseConfig{Endpoint: endpoint, Schema: ClickHouseSchema{Database: db, ProbePrefix: "x"}})
	if _, err := fleet.QueryRequests(ctx, f); err == nil {
		t.Fatal("fleet totals would count requests twice")
	}
}

// The severity filter selects the alerts the breakdown counts under that
// name. Set OMNIEL_CLICKHOUSE and OMNIEL_CLICKHOUSE_HTTP to run.
func TestAlertSeverityFilterMatchesCounts(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := "omniel_test_api_severity"
	sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: db})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if conn, err := ch.Open(&ch.Options{Addr: []string{native}}); err == nil {
			conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
			conn.Close()
		}
	})
	for _, severity := range []uint8{0, 1, 2, 3, 4, 255} {
		must(t, sink.WriteAlert(&detect.Alert{TsNs: time.Now().UnixNano(), Source: detect.SourceSuricata, Type: detect.TypeAlert, Severity: severity}))
	}
	must(t, sink.Close())
	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: endpoint, Schema: ClickHouseSchema{Database: db}})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{SeverityHigh: 2, SeverityMedium: 1, SeverityLow: 3} {
		got, err := store.QueryAlerts(ctx, AlertFilter{Severity: name, Page: 1, PageSize: 10})
		if err != nil || got.Total != want || got.SeverityCounts[name] != want {
			t.Errorf("%s: total %d, counts %v, %v; want %d", name, got.Total, got.SeverityCounts, err, want)
		}
		for _, a := range got.Items {
			if a.Severity != name {
				t.Errorf("%s: got a %s alert", name, a.Severity)
			}
		}
	}
}

// Flows with the same Community ID in different VLANs only show their own
// protocol logs and alerts. Rows without a recorded encapsulation, such as
// those of earlier releases, belong to either.
func TestFlowDetailKeepsVLANsApart(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := "omniel_test_api_vlan"
	conn, err := ch.Open(&ch.Options{Addr: []string{native}})
	must(t, err)
	t.Cleanup(func() {
		conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
		conn.Close()
	})
	sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: db})
	must(t, err)
	must(t, sink.Close())
	for i, encap := range []string{"", "/", "/vlan:10", "/vlan:20/vlan:10", "/vlan:100"} {
		must(t, conn.Exec(ctx, "INSERT INTO "+db+".dns (ts, community_id, query, encapsulation) VALUES (?, '1:x', ?, ?)", time.Unix(int64(1700000000+i), 0), encap, encap))
		must(t, conn.Exec(ctx, "INSERT INTO "+db+".alerts (ts, community_id, detail, encapsulation) VALUES (?, '1:x', ?, ?)", time.Unix(int64(1700000000+i), 0), encap, encap))
	}
	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: endpoint, Schema: ClickHouseSchema{Database: db}})
	must(t, err)
	for i, c := range []struct {
		vlan  uint16
		encap string
	}{{0, "/"}, {10, "/vlan:10"}, {20, "/vlan:20/vlan:10"}} {
		must(t, conn.Exec(ctx, "INSERT INTO "+db+".conn (ts, community_id, vlan) VALUES (?, '1:x', ?)", time.Unix(int64(1700000000+i), 0), c.vlan))
		d, err := store.GetFlow(ctx, "1:x") // the latest flow
		must(t, err)
		if d.Flow.VLAN != c.vlan || len(d.Protocols) != 2 || d.Protocols[0].Fields["query"] != c.encap || d.Protocols[1].Fields["query"] != "" ||
			d.Flow.AlertCount != 2 || len(d.Alerts) != 2 || d.Alerts[0].Detail != c.encap || d.Alerts[1].Detail != "" {
			t.Errorf("vlan %d: %+v", c.vlan, d)
			continue
		}
		if v := d.Protocols[0].VLAN; v == nil || *v != c.vlan || d.Protocols[1].VLAN != nil {
			t.Errorf("vlan %d: protocol logs %+v", c.vlan, d.Protocols)
		}
		if v := d.Alerts[0].VLAN; v == nil || *v != c.vlan || d.Alerts[1].VLAN != nil {
			t.Errorf("vlan %d: alerts %+v", c.vlan, d.Alerts)
		}
	}
	if all, err := store.QueryProtocols(ctx, ProtocolFilter{CommunityID: "1:x", Page: 1, PageSize: 10}); err != nil || all.Total != 5 {
		t.Errorf("search by community id %+v %v", all, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// overviewStore returns a store over a new database holding flows.
func overviewStore(t *testing.T, db string, flows []*pipeline.FlowRecord) *ClickHouseStore {
	t.Helper()
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{native}})
	must(t, err)
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() {
		conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
		conn.Close()
	})
	sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: db})
	must(t, err)
	for _, f := range flows {
		must(t, sink.WriteFlow(0, f))
	}
	must(t, sink.Close())
	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: endpoint, Schema: ClickHouseSchema{Database: db}})
	must(t, err)
	return store
}

func testFlow(transport, proto string) *pipeline.FlowRecord {
	ts := time.Now().Add(-time.Minute).UnixNano()
	return &pipeline.FlowRecord{Transport: transport, ApplicationProtocol: proto, SrcIP: "192.0.2.1", DstIP: "192.0.2.2", FirstSeenNs: ts, LastSeenNs: ts}
}

// The overview lists the top protocols but counts the flows of all of them.
func TestOverviewCountsFlowsOfEveryProtocol(t *testing.T) {
	var flows []*pipeline.FlowRecord
	for i := range 15 {
		flows = append(flows, testFlow("tcp", fmt.Sprintf("proto%d", i)))
	}
	ov, err := overviewStore(t, "omniel_test_api_total", flows).QueryOverview(context.Background(), time.Hour)
	must(t, err)
	if len(ov.Protocols) != 12 || ov.Metrics.TotalFlows != 15 {
		t.Fatalf("%d protocols, %d flows in total, want 12 and 15", len(ov.Protocols), ov.Metrics.TotalFlows)
	}
}

// Filtering flows by a protocol of the overview finds the flows it counts,
// including those labeled with their transport.
func TestFlowProtocolFilterMatchesOverview(t *testing.T) {
	flows := []*pipeline.FlowRecord{testFlow("tcp", "tls"), testFlow("tcp", ""), testFlow("udp", "")}
	check := func(t *testing.T, store Store) {
		ctx := context.Background()
		ov, err := store.QueryOverview(ctx, time.Hour)
		must(t, err)
		if len(ov.Protocols) != len(flows) {
			t.Fatalf("protocols %+v", ov.Protocols)
		}
		for _, p := range ov.Protocols {
			got, err := store.QueryFlows(ctx, FlowFilter{Protocol: p.Protocol, Page: 1, PageSize: 10})
			must(t, err)
			if p.Flows != 1 || got.Total != 1 {
				t.Errorf("%s: %d flows in the overview, %d in the list, want 1", p.Protocol, p.Flows, got.Total)
			}
		}
	}
	t.Run("mock", func(t *testing.T) {
		store := NewMockStore(time.Now())
		store.flows = nil
		for _, f := range flows {
			store.flows = append(store.flows, FromPipelineFlow(f))
		}
		check(t, store)
	})
	t.Run("clickhouse", func(t *testing.T) { check(t, overviewStore(t, "omniel_test_api_protocol", flows)) })
}

// Every part of the overview covers the flows that started in the window. The
// flow list also has those that started earlier and were still active in it.
func TestOverviewCoversFlowsStartedInWindow(t *testing.T) {
	inside, across := testFlow("tcp", "tls"), testFlow("tcp", "ssh")
	across.FirstSeenNs -= int64(2 * time.Hour)
	across.Bytes = [2]uint64{900, 3000} // the largest flow
	flows := []*pipeline.FlowRecord{inside, across}
	check := func(t *testing.T, store Store) {
		ctx := context.Background()
		ov, err := store.QueryOverview(ctx, time.Hour)
		must(t, err)
		if ov.Metrics.TotalFlows != 1 {
			t.Errorf("%d flows in total, want 1", ov.Metrics.TotalFlows)
		}
		if len(ov.Protocols) != 1 || ov.Protocols[0].Protocol != "tls" {
			t.Errorf("protocols %+v, want tls only", ov.Protocols)
		}
		if len(ov.TopFlows) != 1 || ov.TopFlows[0].ApplicationProtocol != "tls" {
			t.Errorf("top flows %+v, want tls only", ov.TopFlows)
		}
		list, err := store.QueryFlows(ctx, FlowFilter{StartNs: time.Now().Add(-time.Hour).UnixNano(), Page: 1, PageSize: 10})
		must(t, err)
		if list.Total != 2 {
			t.Errorf("%d flows in the list, want 2", list.Total)
		}
	}
	t.Run("mock", func(t *testing.T) {
		store := NewMockStore(time.Now())
		store.flows = nil
		for _, f := range flows {
			store.flows = append(store.flows, FromPipelineFlow(f))
		}
		check(t, store)
	})
	t.Run("clickhouse", func(t *testing.T) { check(t, overviewStore(t, "omniel_test_api_window", flows)) })
}

func TestFlowTransportFilterClickHouse(t *testing.T) {
	flows := []*pipeline.FlowRecord{
		testFlow("icmp6", ""),
		testFlow("rsvp", "rsvp"),
	}
	store := overviewStore(t, "omniel_test_api_transport", flows)
	ctx := context.Background()
	for _, tc := range []struct {
		transport string
		want      int
	}{
		{"icmpv6", 1},
		{"icmp6", 1},
		{"rsvp", 1},
		{"46", 1},
	} {
		got, err := store.QueryFlows(ctx, FlowFilter{Transport: tc.transport, Page: 1, PageSize: 10})
		must(t, err)
		if got.Total != tc.want {
			t.Errorf("QueryFlows(transport=%q) total = %d, want %d", tc.transport, got.Total, tc.want)
		}
	}
}
