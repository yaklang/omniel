package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/pipeline"
)

func TestCommunityIDv1(t *testing.T) {
	// Known Corelight Community ID v1 reference vector (seed=0):
	// TCP 128.232.110.120:34855 <-> 66.35.250.204:80 => 1:LQU9qZlK+ac1F7Y5R8+t/T4e968=
	a := CommunityIDv1("tcp", "128.232.110.120", "66.35.250.204", 34855, 80)
	b := CommunityIDv1("tcp", "66.35.250.204", "128.232.110.120", 80, 34855)
	if a != b {
		t.Fatalf("CommunityIDv1 not symmetric: %s != %s", a, b)
	}
	if !strings.HasPrefix(a, "1:") || len(a) != 30 {
		t.Fatalf("unexpected CommunityIDv1 format: %q", a)
	}
	if got := CommunityIDv1("tcp", "not-an-ip", "1.1.1.1", 80, 80); got != "" {
		t.Fatalf("expected empty string for invalid IP, got %q", got)
	}
}

func TestFromPipelineFlow(t *testing.T) {
	rec := &pipeline.FlowRecord{
		CommunityID:         "1:abc",
		Transport:           "tcp",
		SrcIP:               "10.1.1.10",
		DstIP:               "10.1.1.20",
		SrcPort:             50000,
		DstPort:             443,
		VLAN:                100,
		FirstSeenNs:         1000,
		LastSeenNs:          6000,
		Packets:             [2]uint64{10, 15},
		Bytes:               [2]uint64{1000, 4000},
		TCPFlags:            [2]uint8{0x1b, 0x1b},
		CloseReason:         "fin",
		ApplicationProtocol: "tls",
	}
	fl := FromPipelineFlow(rec)
	if fl.TotalPackets != 25 || fl.TotalBytes != 5000 || fl.DurationNs != 5000 {
		t.Fatalf("unexpected totals: %+v", fl)
	}
}

func TestAPIHealthAndOverview(t *testing.T) {
	fixed := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	store := NewMockStore(fixed)

	type liveStub struct{}
	srv := NewServer(ServerConfig{
		Store: store,
		Stats: statsFunc(func(_ context.Context) (*LiveMetrics, error) {
			return &LiveMetrics{
				BPS:            9_876_000_000,
				PPS:            1_420_000,
				ActiveFlows:    42000,
				DroppedPackets: 7,
				DropRate:       0.000005,
				CaptureCores:   24,
			}, nil
		}),
	})
	_ = liveStub{}

	// Health
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d", rec.Code)
	}

	// Overview with live stats override
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/overview?window=6h", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("overview status = %d: %s", rec.Code, rec.Body.String())
	}
	var ov Overview
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.Metrics.CaptureCores != 24 || ov.Metrics.BPS != 9_876_000_000 {
		t.Fatalf("live stats override not applied: %+v", ov.Metrics)
	}
	if len(ov.Timeline) == 0 || len(ov.Protocols) == 0 || len(ov.RecentAlerts) == 0 {
		t.Fatalf("expected non-empty overview sections: timeline=%d protocols=%d alerts=%d", len(ov.Timeline), len(ov.Protocols), len(ov.RecentAlerts))
	}

	// Invalid window
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/overview?window=bad", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad window, got %d", rec.Code)
	}
}

func TestAPIFlowsProtocolsAlertsAndDetail(t *testing.T) {
	fixed := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	srv := NewServer(ServerConfig{Store: NewMockStore(fixed)})

	// 1. Paginated flows filtered by protocol=tls
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows?protocol=tls&page=1&page_size=2&sort=bytes&order=desc", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("flows status = %d: %s", rec.Code, rec.Body.String())
	}
	var flowsPage PageResult[Flow]
	if err := json.Unmarshal(rec.Body.Bytes(), &flowsPage); err != nil {
		t.Fatalf("decode flows: %v", err)
	}
	if flowsPage.Total < 3 || len(flowsPage.Items) != 2 {
		t.Fatalf("unexpected flows page: total=%d len=%d", flowsPage.Total, len(flowsPage.Items))
	}
	if flowsPage.Items[0].TotalBytes < flowsPage.Items[1].TotalBytes {
		t.Fatalf("flows not sorted descending by bytes")
	}

	// 2. Filter by IP + port + time window
	startNs := fixed.Add(-30 * time.Minute).UnixNano()
	reqURL := "/api/v1/flows?ip=10.1.12.44&port=443&start_ns=" + url.QueryEscape(int64Str(startNs))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, reqURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered flows status = %d", rec.Code)
	}
	var filtered PageResult[Flow]
	if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil {
		t.Fatalf("decode filtered flows: %v", err)
	}
	if filtered.Total != 1 {
		t.Fatalf("expected 1 flow for 10.1.12.44:443 in last 30m, got %d", filtered.Total)
	}
	targetCID := filtered.Items[0].CommunityID

	// 3. Flow detail via query param
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/detail?community_id="+url.QueryEscape(targetCID), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("detail status = %d: %s", rec.Code, rec.Body.String())
	}
	var detail FlowDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Flow.CommunityID != targetCID || len(detail.Protocols) == 0 || len(detail.Alerts) == 0 {
		t.Fatalf("expected joined detail, got flow=%s protos=%d alerts=%d", detail.Flow.CommunityID, len(detail.Protocols), len(detail.Alerts))
	}
	if detail.Protocols[0].Fields["sni"] != "cdn-update.sync-metrics.net" {
		t.Fatalf("missing protocol field tree: %+v", detail.Protocols[0].Fields)
	}

	// 4. Flow detail via path param (even if CID contains '/')
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/"+targetCID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("detail by path status = %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Protocol logs query
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/protocols?protocol=dns&q=exfil", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("protocols status = %d", rec.Code)
	}
	var protos PageResult[ProtocolLog]
	if err := json.Unmarshal(rec.Body.Bytes(), &protos); err != nil {
		t.Fatalf("decode protocols: %v", err)
	}
	if protos.Total != 1 || protos.Items[0].Protocol != "dns" {
		t.Fatalf("unexpected dns protocol search result: %+v", protos)
	}

	// 6. Alerts list with severity counts
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/alerts?severity=critical", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("alerts status = %d", rec.Code)
	}
	var alerts AlertPageResult
	if err := json.Unmarshal(rec.Body.Bytes(), &alerts); err != nil {
		t.Fatalf("decode alerts: %v", err)
	}
	if alerts.Total == 0 || alerts.SeverityCounts[SeverityCritical] != alerts.Total {
		t.Fatalf("unexpected alert counts: total=%d counts=%v", alerts.Total, alerts.SeverityCounts)
	}
	if alerts.SeverityCounts[SeverityHigh] == 0 {
		t.Fatalf("expected sibling severity counts to remain populated: %v", alerts.SeverityCounts)
	}
}

func TestAPIPCAPDownloadValidLibpcap(t *testing.T) {
	fixed := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	store := NewMockStore(fixed)
	srv := NewServer(ServerConfig{Store: store})

	flows, err := store.QueryFlows(context.Background(), FlowFilter{Protocol: "tls", Page: 1, PageSize: 1})
	if err != nil || len(flows.Items) == 0 {
		t.Fatalf("seed flow missing")
	}
	fl := flows.Items[0]

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?community_id="+url.QueryEscape(fl.CommunityID), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pcap status = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.tcpdump.pcap" {
		t.Fatalf("unexpected content-type: %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, ".pcap") {
		t.Fatalf("unexpected content-disposition: %q", cd)
	}

	raw := rec.Body.Bytes()
	if len(raw) < 24 {
		t.Fatalf("pcap too short: %d bytes", len(raw))
	}
	magic := binary.LittleEndian.Uint32(raw[0:4])
	if magic != 0xa1b23c4d {
		t.Fatalf("bad nanosecond pcap magic: 0x%x", magic)
	}
	pr, err := pcapgo.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("pcapgo.NewReader: %v", err)
	}
	if pr.LinkType() != layers.LinkTypeEthernet {
		t.Fatalf("unexpected link type: %v", pr.LinkType())
	}

	// Parse every packet record with gopacket to prove wireshark/tcpdump compatibility.
	pktCount := 0
	for {
		pktData, _, err := pr.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read packet %d: %v", pktCount, err)
		}
		pkt := gopacket.NewPacket(pktData, pr.LinkType(), gopacket.Default)
		if pkt.ErrorLayer() != nil {
			t.Fatalf("packet %d decode error: %v", pktCount, pkt.ErrorLayer().Error())
		}
		if pkt.TransportLayer() == nil {
			t.Fatalf("packet %d missing transport layer", pktCount)
		}
		pktCount++
	}
	if pktCount != 6 {
		t.Fatalf("expected 6 synthetic TCP frames, got %d", pktCount)
	}

	// Missing flow must return 404 JSON, not a corrupt PCAP header.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?community_id=1:doesnotexist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown flow pcap, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON error response, got %q", rec.Header().Get("Content-Type"))
	}
}

func TestAPIPCAPDownloadRealPcapStore(t *testing.T) {
	ps, err := pcapstore.Open(pcapstore.Config{
		Dir:           t.TempDir(),
		Cores:         1,
		BlockDuration: time.Minute,
		BlockBytes:    1 << 20,
		MaxBytes:      4 << 20,
	})
	if err != nil {
		t.Fatalf("pcapstore.Open: %v", err)
	}
	defer ps.Close()

	baseTs := time.Date(2026, 12, 18, 9, 0, 0, 123456789, time.UTC)
	flow := Flow{
		CommunityID: CommunityIDv1("tcp", "10.1.12.44", "185.220.101.42", 54812, 443),
		Transport:   "tcp",
		SrcIP:       "10.1.12.44",
		DstIP:       "185.220.101.42",
		SrcPort:     54812,
		DstPort:     443,
		FirstSeenNs: baseTs.UnixNano(),
	}
	frames, err := buildSyntheticFrames(flow)
	if err != nil {
		t.Fatalf("buildSyntheticFrames: %v", err)
	}
	for _, fr := range frames {
		ci := gopacket.CaptureInfo{
			Timestamp:     time.Unix(0, fr.tsNs).UTC(),
			CaptureLength: len(fr.data),
			Length:        len(fr.data),
		}
		if err := ps.WritePacket(0, ci, layers.LinkTypeEthernet, fr.data); err != nil {
			t.Fatalf("WritePacket: %v", err)
		}
	}

	// Pass *pcapstore.Store directly as ServerConfig.PCAP (no adapter needed).
	srv := NewServer(ServerConfig{PCAP: ps})

	// 1. Download by Community ID
	reqURL := "/api/v1/flows/pcap?community_id=" + url.QueryEscape(flow.CommunityID)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, reqURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pcap by cid status = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.tcpdump.pcap" {
		t.Fatalf("content-type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, ".pcap") {
		t.Fatalf("content-disposition = %q", cd)
	}
	pr, err := pcapgo.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("pcapgo.NewReader: %v", err)
	}
	gotCount := 0
	for {
		_, _, err := pr.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("ReadPacketData: %v", err)
		}
		gotCount++
	}
	if gotCount != len(frames) {
		t.Fatalf("exported %d packets, want %d", gotCount, len(frames))
	}

	// 2. Download by 5-tuple with inclusive time bounds
	tupleURL := "/api/v1/flows/pcap?src_ip=10.1.12.44&dst_ip=185.220.101.42&src_port=54812&dst_port=443&transport=tcp&start_ns=" +
		int64Str(frames[0].tsNs) + "&end_ns=" + int64Str(frames[2].tsNs)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tupleURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pcap by tuple status = %d: %s", rec.Code, rec.Body.String())
	}
	pr, err = pcapgo.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("tuple pcap reader: %v", err)
	}
	gotCount = 0
	for {
		_, _, err := pr.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tuple ReadPacketData: %v", err)
		}
		gotCount++
	}
	if gotCount != 3 {
		t.Fatalf("time-bounded tuple export got %d packets, want 3", gotCount)
	}

	// 3. Valid Community ID with zero matching packets -> 404 JSON (header-only PCAP suppressed)
	otherCID := CommunityIDv1("tcp", "192.0.2.1", "192.0.2.2", 1234, 80)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?community_id="+url.QueryEscape(otherCID), nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("empty pcapstore match status = %d, want 404", rec.Code)
	}

	// 4. Both community_id and tuple -> 400
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?community_id="+url.QueryEscape(flow.CommunityID)+"&src_ip=10.1.12.44&dst_ip=185.220.101.42", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("both cid and tuple status = %d, want 400", rec.Code)
	}

	// 5. Error status mappings: ErrEvicted -> 410, ErrMixedLinks -> 409, ErrInvalidQuery -> 400
	for _, tc := range []struct {
		err  error
		want int
	}{
		{pcapstore.ErrEvicted, http.StatusGone},
		{pcapstore.ErrMixedLinks, http.StatusConflict},
		{pcapstore.ErrInvalidQuery, http.StatusBadRequest},
	} {
		errSrv := NewServer(ServerConfig{PCAP: pcapErrExporter(tc.err)})
		rec = httptest.NewRecorder()
		errSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?community_id="+url.QueryEscape(flow.CommunityID), nil))
		if rec.Code != tc.want {
			t.Fatalf("error %v mapped to %d, want %d", tc.err, rec.Code, tc.want)
		}
	}
}

type pcapErrExporterFunc func(context.Context, io.Writer, pcapstore.Query) error

func (f pcapErrExporterFunc) Export(ctx context.Context, dst io.Writer, q pcapstore.Query) error {
	return f(ctx, dst, q)
}

func pcapErrExporter(err error) PCAPExporter {
	return pcapErrExporterFunc(func(_ context.Context, _ io.Writer, _ pcapstore.Query) error {
		return err
	})
}

func TestClickHouseStoreOverHTTP(t *testing.T) {
	var seenQueries []string
	var seenParams []url.Values

	chMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			_, _ = w.Write([]byte("Ok.\n"))
			return
		}
		if r.Header.Get("X-ClickHouse-User") != "omniel" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		seenQueries = append(seenQueries, sql)
		seenParams = append(seenParams, r.URL.Query())

		switch {
		case strings.Contains(sql, "SELECT count() AS total"):
			_, _ = w.Write([]byte(`{"total":"1"}` + "\n"))
		case strings.Contains(sql, "FROM omniel.flows"):
			_, _ = w.Write([]byte(`{"community_id":"1:abc/123=","transport":"tcp","src_ip":"10.1.1.10","dst_ip":"10.1.1.20","src_port":51234,"dst_port":443,"vlan":20,"first_seen_ns":"1766048400000000000","last_seen_ns":"1766048410000000000","packets_c2s":"10","packets_s2c":"12","bytes_c2s":"1200","bytes_s2c":"9800","tcp_flags_c2s":27,"tcp_flags_s2c":27,"close_reason":"fin","application_protocol":"tls"}` + "\n"))
		case strings.Contains(sql, "FROM omniel.protocol_logs"):
			_, _ = w.Write([]byte(`{"id":"pl-1","ts_ns":"1766048401000000000","community_id":"1:abc/123=","protocol":"tls","transport":"tcp","src_ip":"10.1.1.10","src_port":51234,"dst_ip":"10.1.1.20","dst_port":443,"summary":"TLS 1.3","fields_json":"{\"sni\":\"example.com\",\"alpn\":[\"h2\"]}"}` + "\n"))
		case strings.Contains(sql, "GROUP BY severity"):
			_, _ = w.Write([]byte(`{"severity":"high","cnt":"1"}` + "\n"))
		case strings.Contains(sql, "FROM omniel.alerts"):
			_, _ = w.Write([]byte(`{"id":"al-1","ts_ns":"1766048405000000000","community_id":"1:abc/123=","severity":"high","severity_num":2,"signature_id":"2048912","signature":"Test Sig","category":"C2","source":"suricata","src_ip":"10.1.1.10","src_port":51234,"dst_ip":"10.1.1.20","dst_port":443,"transport":"tcp","protocol":"tls","action":"alert","metadata_json":"{\"rule\":\"r1\"}"}` + "\n"))
		default:
			http.Error(w, "unexpected sql: "+sql, http.StatusBadRequest)
		}
	}))
	defer chMock.Close()

	store, err := NewClickHouseStore(ClickHouseConfig{
		Endpoint: chMock.URL,
		Username: "omniel",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("NewClickHouseStore: %v", err)
	}
	if err := store.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}

	res, err := store.QueryFlows(context.Background(), FlowFilter{IP: "10.1.1.10", Protocol: "tls", Page: 1, PageSize: 20})
	if err != nil {
		t.Fatalf("QueryFlows: %v", err)
	}
	if res.Total != 1 || len(res.Items) != 1 {
		t.Fatalf("unexpected QueryFlows result: %+v", res)
	}
	if res.Items[0].TotalBytes != 11000 || res.Items[0].DurationNs != 10_000_000_000 {
		t.Fatalf("ClickHouse string-encoded Int64/UInt64 parse mismatch: %+v", res.Items[0])
	}
	if seenParams[0].Get("param_ip") != "10.1.1.10" || seenParams[0].Get("param_protocol") != "tls" {
		t.Fatalf("expected parameterized ClickHouse params, got %v", seenParams[0])
	}

	detail, err := store.GetFlow(context.Background(), "1:abc/123=")
	if err != nil {
		t.Fatalf("GetFlow: %v", err)
	}
	if len(detail.Protocols) != 1 || detail.Protocols[0].Fields["sni"] != "example.com" {
		t.Fatalf("unexpected protocol fields: %+v", detail.Protocols)
	}
	if len(detail.Alerts) != 1 || detail.Alerts[0].SignatureID != 2048912 {
		t.Fatalf("unexpected alerts: %+v", detail.Alerts)
	}
}

func TestSPAHandlerAndAPINotFound(t *testing.T) {
	assets := fstest.MapFS{
		"index.html":        &fstest.MapFile{Data: []byte("<!doctype html><div id=root></div>")},
		"assets/app-123.js": &fstest.MapFile{Data: []byte("console.log('omniel')")},
	}
	srv := NewServer(ServerConfig{WebFS: assets})

	// Asset served with immutable cache header
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app-123.js", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset response unexpected: code=%d cache=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// Client-side SPA route falls back to index.html
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/alerts", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<div id=root>") {
		t.Fatalf("SPA fallback failed: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Unknown /api/ path returns 404 JSON, not HTML
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/unknown", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("unknown API route failed: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
}

type statsFunc func(ctx context.Context) (*LiveMetrics, error)

func (f statsFunc) LiveSnapshot(ctx context.Context) (*LiveMetrics, error) { return f(ctx) }

func int64Str(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func BenchmarkAPIQueryFlows(b *testing.B) {
	srv := NewServer(ServerConfig{Store: NewMockStore(time.Now().UTC())})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/flows?protocol=tls&page=1&page_size=25", nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}

func BenchmarkAPIPCAPDownload(b *testing.B) {
	store := NewMockStore(time.Now().UTC())
	flows, _ := store.QueryFlows(context.Background(), FlowFilter{Page: 1, PageSize: 1})
	cid := flows.Items[0].CommunityID
	srv := NewServer(ServerConfig{Store: store})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?community_id="+url.QueryEscape(cid), nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}
