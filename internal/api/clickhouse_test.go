package api

import (
	"context"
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
	if detail.Flow.Probe != "" || detail.Flow.AlertCount != 1 || detail.Alerts[0].Detail != "port 18443" || detail.Alerts[0].Severity != SeverityLow {
		t.Fatalf("alerts %+v", detail.Alerts)
	}
	if _, err := store.GetFlow(ctx, "1:missing"); err != ErrNotFound {
		t.Fatalf("missing flow: %v", err)
	}

	protos, err := store.QueryProtocols(ctx, ProtocolFilter{Protocol: "tls", Query: "t13d3112h2", Page: 1, PageSize: 10})
	if err != nil || protos.Total != 1 {
		t.Fatalf("protocol search %+v %v", protos, err)
	}
	if none, err := store.QueryProtocols(ctx, ProtocolFilter{Protocol: "nosuch", Page: 1, PageSize: 10}); err != nil || none.Total != 0 {
		t.Fatalf("unknown protocol %+v %v", none, err)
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

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
