package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

// The web UI offers the asset inventory only where the server has it.
func TestHealthReportsAssets(t *testing.T) {
	for _, assets := range []http.Handler{nil, http.NotFoundHandler()} {
		for name, store := range map[string]Store{"ok": NewMockStore(time.Now()), "degraded": downStore{NewMockStore(time.Now())}} {
			rec := httptest.NewRecorder()
			NewServer(ServerConfig{Store: store, Assets: assets}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
			var h struct {
				Status string
				Assets *bool `json:"assets_enabled"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
				t.Fatal(err)
			}
			if h.Status != name || h.Assets == nil || *h.Assets != (assets != nil) {
				t.Errorf("assets served %v, store %s: %s", assets != nil, name, rec.Body)
			}
		}
	}
}

type downStore struct{ Store }

func (downStore) Health(context.Context) error { return errors.New("store down") }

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

// Presets and other durations ignore case and surrounding space alike.
func TestParseWindowNormalizesDurations(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		" 1h ": time.Hour, "1H": time.Hour,
		" 2h ": 2 * time.Hour, "2H": 2 * time.Hour, "1H30M": 90 * time.Minute,
	} {
		if d, err := parseWindow(raw); err != nil || d != want {
			t.Errorf("parseWindow(%q) = %v, %v, want %v", raw, d, err, want)
		}
	}
	for _, raw := range []string{"bad", "2 h", "0h", "-1h", "169h"} {
		if d, err := parseWindow(raw); err == nil {
			t.Errorf("parseWindow(%q) = %v, want an error", raw, d)
		}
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
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/alerts?severity=high", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("alerts status = %d", rec.Code)
	}
	var alerts AlertPageResult
	if err := json.Unmarshal(rec.Body.Bytes(), &alerts); err != nil {
		t.Fatalf("decode alerts: %v", err)
	}
	if alerts.Total == 0 || alerts.SeverityCounts[SeverityHigh] != alerts.Total {
		t.Fatalf("unexpected alert counts: total=%d counts=%v", alerts.Total, alerts.SeverityCounts)
	}
	if alerts.SeverityCounts[SeverityMedium] == 0 {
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
		CommunityID: pipeline.CommunityID("tcp", netip.MustParseAddr("10.1.12.44"), netip.MustParseAddr("185.220.101.42"), 54812, 443),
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
	otherCID := pipeline.CommunityID("tcp", netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 1234, 80)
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

// One flow captured untagged and in two VLANs, the second one double tagged.
func TestAPIPCAPDownloadByVLAN(t *testing.T) {
	ps, err := pcapstore.Open(pcapstore.Config{Dir: t.TempDir(), Cores: 1, BlockDuration: time.Minute, BlockBytes: 1 << 20, MaxBytes: 4 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	flow := Flow{Transport: "udp", SrcIP: "192.0.2.1", DstIP: "192.0.2.2", SrcPort: 5000, DstPort: 53, FirstSeenNs: time.Now().UnixNano(),
		CommunityID: pipeline.CommunityID("udp", netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 5000, 53)}
	frames, err := buildSyntheticFrames(flow)
	if err != nil {
		t.Fatal(err)
	}
	// The tag's priority bits are not part of the ID.
	tags := map[string][]byte{"0": nil, "10": {0x81, 0, 0xe0, 10}, "20": {0x88, 0xa8, 0, 20, 0x81, 0, 0, 10}}
	for _, fr := range frames {
		for _, tag := range tags {
			d := slices.Concat(fr.data[:12], tag, fr.data[12:])
			if err := ps.WritePacket(0, gopacket.CaptureInfo{Timestamp: time.Unix(0, fr.tsNs), CaptureLength: len(d), Length: len(d)}, layers.LinkTypeEthernet, d); err != nil {
				t.Fatal(err)
			}
		}
	}
	srv := NewServer(ServerConfig{PCAP: ps})
	get := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?"+query, nil))
		return rec
	}
	count := func(query string, tag []byte) int {
		t.Helper()
		rec := get(query)
		r, err := pcapgo.NewReader(rec.Body)
		if err != nil {
			t.Fatalf("%s: %d %v", query, rec.Code, err)
		}
		for n := 0; ; n++ {
			d, _, err := r.ReadPacketData()
			if err == io.EOF {
				return n
			}
			if err != nil || !bytes.HasPrefix(d[12:], append(slices.Clone(tag), 8, 0)) && strings.Contains(query, "vlan") {
				t.Fatalf("%s: packet % x, %v", query, d[:min(len(d), 24)], err)
			}
		}
	}
	check := func() {
		t.Helper()
		for _, key := range []string{"community_id=" + url.QueryEscape(flow.CommunityID), "src_ip=192.0.2.1&dst_ip=192.0.2.2&src_port=5000&dst_port=53&transport=udp"} {
			if n := count(key, nil); n != len(frames)*len(tags) {
				t.Errorf("%s: %d packets", key, n)
			}
			for id, tag := range tags {
				if n := count(key+"&vlan="+id, tag); n != len(frames) {
					t.Errorf("%s in VLAN %s: %d packets", key, id, n)
				}
			}
			if code := get(key + "&vlan=30").Code; code != http.StatusNotFound {
				t.Errorf("%s in another VLAN: %d", key, code)
			}
			for _, bad := range []string{"4096", "-1", "x"} {
				if code := get(key + "&vlan=" + bad).Code; code != http.StatusBadRequest {
					t.Errorf("vlan=%s: %d", bad, code)
				}
			}
		}
	}
	check() // buffered packets
	if err := ps.Close(); err != nil {
		t.Fatal(err)
	}
	check() // packets on disk
}

// A page past the end is empty, however large its number is.
func TestPageNumberDoesNotOverflow(t *testing.T) {
	var offsets []uint64
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sql, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(sql), "OFFSET") {
			io.WriteString(w, `{"total":"3"}`)
			return
		}
		n, err := strconv.ParseUint(r.URL.Query().Get("param_offset"), 10, 64)
		if err != nil || !strings.Contains(string(sql), "{offset:UInt64}") {
			http.Error(w, "bad offset", http.StatusBadRequest)
			return
		}
		offsets = append(offsets, n)
	}))
	defer ch.Close()
	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: ch.URL})
	if err != nil {
		t.Fatal(err)
	}
	for name, srv := range map[string]*Server{"mock": NewServer(ServerConfig{}), "clickhouse": NewServer(ServerConfig{Store: store})} {
		for _, path := range []string{"flows", "protocols", "alerts"} {
			for _, page := range []int{21474838, 1<<61 + 1, math.MaxInt} {
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/"+path+"?page_size=200&page="+strconv.Itoa(page), nil))
				var res PageResult[json.RawMessage]
				if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK || len(res.Items) != 0 || res.Total == 0 || res.Page != page {
					t.Errorf("%s %s page %d: %d %.200s", name, path, page, rec.Code, rec.Body)
				}
			}
		}
	}
	if len(offsets) != 9 || slices.Min(offsets) != 21474837*200 {
		t.Errorf("offsets %d", offsets)
	}
}

// A flow detail lists at most 200 protocol logs and alerts but counts all.
func TestFlowDetailCountsEventsPastTheLimit(t *testing.T) {
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sql, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(string(sql), "GROUP BY sev"):
		case strings.Contains(string(sql), "OFFSET"):
			n, _ := strconv.Atoi(r.URL.Query().Get("param_limit"))
			io.WriteString(w, strings.Repeat("{}\n", n))
		case strings.Contains(string(sql), "count()") && strings.Contains(string(sql), "alerts"):
			io.WriteString(w, `{"total":"250"}`)
		case strings.Contains(string(sql), "count()"):
			io.WriteString(w, `{"total":"300"}`)
		default:
			io.WriteString(w, `{"community_id":"1:x"}`)
		}
	}))
	defer ch.Close()
	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: ch.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"detail?community_id=1:x", "1:x"} {
		rec := httptest.NewRecorder()
		NewServer(ServerConfig{Store: store}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/"+path, nil))
		var res struct {
			Flow           Flow              `json:"flow"`
			Protocols      []json.RawMessage `json:"protocols"`
			ProtocolsTotal int               `json:"protocols_total"`
			Alerts         []json.RawMessage `json:"alerts"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %.200s", path, rec.Code, rec.Body)
		}
		if len(res.Protocols) != 200 || res.ProtocolsTotal != 300 || len(res.Alerts) != 200 || res.Flow.AlertCount != 250 {
			t.Errorf("%s: %d of %d protocol logs, %d of %d alerts", path, len(res.Protocols), res.ProtocolsTotal, len(res.Alerts), res.Flow.AlertCount)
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

// A sensor has no probes to choose from, as for the flow detail.
// Protocol logs and alerts name the probe and outermost VLAN of their flow, as
// the PCAP route takes them.
func TestLogsAndAlertsNameProbeAndVLAN(t *testing.T) {
	encaps := []string{"", "/", "/vlan:10", "/vlan:20/vlan:10", "/vxlan:192.0.2.1~192.0.2.2:100"}
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch sql := string(body); {
		case strings.Contains(sql, "AS total"):
			fmt.Fprintf(w, `{"total":"%d"}`, len(encaps))
		case strings.Contains(sql, "AS sev"):
		case !strings.Contains(sql, "_database"):
			http.Error(w, "the query does not select the probe", http.StatusBadRequest)
		default:
			for _, e := range encaps {
				fmt.Fprintf(w, `{"_database":"probe_east","community_id":"1:x","encap":%q,"fields":"{\"encapsulation\":\"%s\"}"}`+"\n", e, e)
			}
		}
	}))
	defer ch.Close()
	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: ch.URL, Schema: ClickHouseSchema{ProbePrefix: "probe_"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(ServerConfig{Store: store})
	for _, path := range []string{"/api/v1/protocols", "/api/v1/alerts"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		var res PageResult[map[string]any]
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || len(res.Items) != len(encaps) {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		for i, want := range []any{nil, 0., 10., 20., 0.} {
			if got := res.Items[i]; got["probe"] != "east" || got["vlan"] != want {
				t.Errorf("%s, encapsulation %q: probe %v, vlan %v, want east, %v", path, encaps[i], got["probe"], got["vlan"], want)
			}
		}
	}
}

func TestAPIPCAPProbeOnSensor(t *testing.T) {
	srv := NewServer(ServerConfig{PCAP: pcapErrExporter(nil)})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?community_id=1:abc&probe=east", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d %s", rec.Code, rec.Body)
	}
}

// An export that fails after the response started must not look complete.
func TestAPIPCAPDownloadAbortsOnMidStreamError(t *testing.T) {
	for _, exportErr := range []error{pcapstore.ErrEvicted, pcapstore.ErrMixedLinks} {
		for _, size := range []int{64, 64 << 10} { // below and above the server's write buffer
			srv := httptest.NewServer(NewServer(ServerConfig{PCAP: pcapErrExporterFunc(
				func(_ context.Context, dst io.Writer, _ pcapstore.Query) error {
					if _, err := dst.Write(make([]byte, pcapGlobalHeaderLen+size)); err != nil {
						return err
					}
					return exportErr
				})}))
			resp, err := srv.Client().Get(srv.URL + "/api/v1/flows/pcap?community_id=1:abc")
			if err == nil {
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			srv.Close()
			if err == nil {
				t.Errorf("%v after %d bytes: download completed without an error", exportErr, size)
			}
		}
	}
}

func TestOverviewKeepsLiveStatsWhenStoreFails(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	store, err := NewClickHouseStore(ClickHouseConfig{Endpoint: dead.URL})
	if err != nil {
		t.Fatal(err)
	}
	live := statsFunc(func(context.Context) (*LiveMetrics, error) {
		return &LiveMetrics{BPS: 1e9, ActiveFlows: 42, CaptureCores: 4}, nil
	})
	rec := httptest.NewRecorder()
	NewServer(ServerConfig{Store: store, Stats: live}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	var ov Overview
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if ov.Error == "" || ov.Metrics.BPS != 1e9 || ov.Metrics.ActiveFlows != 42 || ov.TopFlows == nil {
		t.Fatalf("got %+v", ov)
	}
	rec = httptest.NewRecorder()
	NewServer(ServerConfig{Store: store}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("without live stats: status %d", rec.Code)
	}
}

func TestAPITimeParamRange(t *testing.T) {
	srv := NewServer(ServerConfig{Store: NewMockStore(time.Now()), PCAP: pcapErrExporter(nil)})
	status := func(path string) int {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code
	}
	for _, path := range []string{"/api/v1/flows", "/api/v1/protocols", "/api/v1/alerts", "/api/v1/flows/pcap"} {
		for _, param := range []string{"from", "to", "start_ns", "end_ns"} {
			for _, bad := range []string{
				"1600-01-01T00:00:00Z",
				"1969-12-31T23:59:59Z",
				"2262-04-11T23:47:16.854775808Z",
				"2300-01-01T00:00:00Z",
				"9999-01-01T00:00:00Z",
			} {
				if code := status(path + "?community_id=1:abc&" + param + "=" + bad); code != http.StatusBadRequest {
					t.Errorf("%s %s=%s status = %d, want 400", path, param, bad, code)
				}
			}
		}
	}

	for raw, want := range map[string]int64{
		"1970-01-01T00:00:00Z":           0,
		"1970-01-01T08:00:00.5+08:00":    500_000_000,
		"2262-04-11T23:47:16.854775807Z": math.MaxInt64,
	} {
		if got, err := parseOptionalTimeNs("", raw); err != nil || got != want {
			t.Errorf("parseOptionalTimeNs(%q) = %d, %v; want %d", raw, got, err, want)
		}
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

// flowStore answers GetFlow for a single Community ID.
type flowStore struct {
	Store
	cid string
}

func (s flowStore) GetFlow(_ context.Context, cid string) (*FlowDetail, error) {
	if cid != s.cid {
		return nil, ErrNotFound
	}
	return &FlowDetail{Flow: Flow{CommunityID: cid}}, nil
}

func TestFlowDetailByPathKeepsSlashes(t *testing.T) {
	for _, cid := range []string{
		"1:IJTttw2CV+Tw/0fNiUY6OszzFIo=",
		"1:IJTttw2CV+Tw//0fNiUY6OszzFI=",
		"1://Tttw2CV+Tw///NiUY6OszzFIo=",
	} {
		srv := NewServer(ServerConfig{Store: flowStore{cid: cid}})
		for _, id := range []string{cid, url.PathEscape(cid), strings.Replace(cid, "/", "%2F", 1)} {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/flows/"+id, nil)
			before := *req.URL
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("GET %s: status %d, location %q", id, rec.Code, rec.Header().Get("Location"))
			}
			if *req.URL != before {
				t.Errorf("GET %s: request URL changed to %+v", id, *req.URL)
			}
		}
	}

	// Paths that hold no Community ID are still cleaned by the mux.
	rec := httptest.NewRecorder()
	NewServer(ServerConfig{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows//detail", nil))
	if loc := rec.Header().Get("Location"); loc != "/api/v1/flows/detail" {
		t.Errorf("GET /api/v1/flows//detail: status %d, location %q", rec.Code, loc)
	}
}

func TestAPIPCAPDownloadWriteTimeoutReleasesBlockFD(t *testing.T) {
	orig := pcapWriteTimeout
	pcapWriteTimeout = 150 * time.Millisecond
	t.Cleanup(func() { pcapWriteTimeout = orig })

	dir := t.TempDir()
	ps, err := pcapstore.Open(pcapstore.Config{
		Dir:           dir,
		Cores:         1,
		BlockDuration: time.Hour,
		BlockBytes:    2 << 20,
		MaxBytes:      16 << 20,
	})
	if err != nil {
		t.Fatalf("pcapstore.Open: %v", err)
	}
	defer ps.Close()

	srcMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	dstMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 2}
	srcIP := net.IPv4(10, 1, 12, 44).To4()
	dstIP := net.IPv4(10, 1, 12, 45).To4()
	cid := pipeline.CommunityID("tcp", netip.MustParseAddr("10.1.12.44"), netip.MustParseAddr("10.1.12.45"), 54812, 443)
	payload := bytes.Repeat([]byte("A"), 1400)
	raw, err := serializeTCPFrame(srcMAC, dstMAC, srcIP, dstIP, true, 54812, 443, 1000, 2000, false, true, true, false, payload)
	if err != nil {
		t.Fatalf("serializeTCPFrame: %v", err)
	}

	// Populate multiple rotated blocks so the export streams from a sealed block.
	baseTs := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	for i := range 3600 {
		ci := gopacket.CaptureInfo{
			Timestamp:     baseTs.Add(time.Duration(i) * time.Microsecond),
			CaptureLength: len(raw),
			Length:        len(raw),
		}
		if err := ps.WritePacket(0, ci, layers.LinkTypeEthernet, raw); err != nil {
			t.Fatalf("WritePacket %d: %v", i, err)
		}
	}

	matches, err := filepath.Glob(filepath.Join(dir, "*.pcap"))
	if err != nil || len(matches) < 2 {
		t.Fatalf("expected rotated pcap blocks, got %v (err=%v)", matches, err)
	}
	slices.Sort(matches)
	sealedBlock := matches[0]

	apiSrv := NewServer(ServerConfig{PCAP: ps})
	handlerDone := make(chan struct{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			apiSrv.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go httpSrv.Serve(ln)
	defer httpSrv.Close()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	req := fmt.Sprintf("GET /api/v1/flows/pcap?community_id=%s HTTP/1.1\r\nHost: localhost\r\n\r\n", url.QueryEscape(cid))
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}

	select {
	case <-handlerDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("PCAP handler remained blocked for slow reader; sealed block open=%v", isPathOpen(sealedBlock))
	}

	if isPathOpen(sealedBlock) {
		t.Fatalf("sealed block %s remained open after handler returned", sealedBlock)
	}
}

func TestAPIPCAPDownloadRefreshesWriteDeadline(t *testing.T) {
	orig := pcapWriteTimeout
	pcapWriteTimeout = 150 * time.Millisecond
	t.Cleanup(func() { pcapWriteTimeout = orig })

	// Stream chunks spanning longer than both pcapWriteTimeout and Server.WriteTimeout.
	const chunks = 4
	const chunkSize = 8 << 10
	exporter := pcapErrExporterFunc(func(_ context.Context, dst io.Writer, _ pcapstore.Query) error {
		if _, err := dst.Write(make([]byte, pcapGlobalHeaderLen)); err != nil {
			return err
		}
		buf := bytes.Repeat([]byte("P"), chunkSize)
		for range chunks {
			if _, err := dst.Write(buf); err != nil {
				return err
			}
			time.Sleep(70 * time.Millisecond)
		}
		return nil
	})

	// 1. Server with WriteTimeout: active PCAP stream extends past WriteTimeout.
	srv := httptest.NewUnstartedServer(NewServer(ServerConfig{PCAP: exporter}))
	srv.Config.WriteTimeout = 150 * time.Millisecond
	srv.Start()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/api/v1/flows/pcap?community_id=1:abc")
	if err != nil {
		t.Fatalf("streaming GET: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("reading streaming PCAP: %v", err)
	}
	if want := pcapGlobalHeaderLen + chunks*chunkSize; len(body) != want {
		t.Fatalf("body len = %d, want %d", len(body), want)
	}

	// 2. Server with WriteTimeout == 0: keep-alive connection remains usable after pcapWriteTimeout elapses.
	srvNoTO := httptest.NewServer(NewServer(ServerConfig{PCAP: exporter}))
	defer srvNoTO.Close()
	client := srvNoTO.Client()

	resp, err = client.Get(srvNoTO.URL + "/api/v1/flows/pcap?community_id=1:abc")
	if err != nil {
		t.Fatalf("keep-alive PCAP GET: %v", err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("keep-alive PCAP read: %v", err)
	}

	time.Sleep(200 * time.Millisecond)
	resp, err = client.Get(srvNoTO.URL + "/api/v1/health")
	if err != nil {
		t.Fatalf("follow-up keep-alive GET: %v", err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("follow-up status=%d err=%v", resp.StatusCode, err)
	}
}

func TestAPIPCAPDownloadRefreshesWriteDeadlineBeforeErrorOrEmpty(t *testing.T) {
	orig := pcapWriteTimeout
	pcapWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { pcapWriteTimeout = orig })

	slowEmpty := pcapErrExporterFunc(func(_ context.Context, dst io.Writer, _ pcapstore.Query) error {
		time.Sleep(90 * time.Millisecond)
		_, err := dst.Write(make([]byte, pcapGlobalHeaderLen))
		return err
	})
	slowErr := pcapErrExporterFunc(func(_ context.Context, _ io.Writer, _ pcapstore.Query) error {
		time.Sleep(90 * time.Millisecond)
		return pcapstore.ErrEvicted
	})

	for _, tc := range []struct {
		name     string
		exporter pcapErrExporterFunc
		wantCode int
	}{
		{"empty_result", slowEmpty, http.StatusNotFound},
		{"error_before_packets", slowErr, http.StatusGone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(NewServer(ServerConfig{PCAP: tc.exporter}))
			srv.Config.WriteTimeout = 60 * time.Millisecond
			srv.Start()
			defer srv.Close()

			resp, err := srv.Client().Get(srv.URL + "/api/v1/flows/pcap?community_id=1:abc")
			if err != nil {
				t.Fatalf("GET after WriteTimeout elapsed: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if resp.StatusCode != tc.wantCode {
				t.Fatalf("status = %d body=%s, want %d", resp.StatusCode, body, tc.wantCode)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
				t.Fatalf("Content-Type = %q, want JSON", ct)
			}
		})
	}

	// Keep-alive remains usable after an empty 404 when Server.WriteTimeout == 0.
	srvNoTO := httptest.NewServer(NewServer(ServerConfig{PCAP: slowEmpty}))
	defer srvNoTO.Close()
	client := srvNoTO.Client()
	resp, err := client.Get(srvNoTO.URL + "/api/v1/flows/pcap?community_id=1:abc")
	if err != nil {
		t.Fatalf("keep-alive 404 GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	time.Sleep(250 * time.Millisecond)
	resp, err = client.Get(srvNoTO.URL + "/api/v1/health")
	if err != nil {
		t.Fatalf("follow-up keep-alive GET after 404: %v", err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("follow-up status=%d err=%v", resp.StatusCode, err)
	}
}

func isPathOpen(target string) bool {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if link, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && link == target {
			return true
		}
	}
	return false
}

func TestParseIPProtoNetworkProtocols(t *testing.T) {
	for name, want := range map[string]uint8{
		"igmp":   2,
		"rsvp":   46,
		"ospf":   89,
		"pim":    103,
		"vrrp":   112,
		"l2tp":   115,
		"icmp6":  58,
		"icmpv6": 58,
	} {
		got, err := parseIPProto(name)
		if err != nil || got != want {
			t.Errorf("parseIPProto(%q) = %d, %v; want %d", name, got, err, want)
		}
	}

	ps, err := pcapstore.Open(pcapstore.Config{
		Dir:           t.TempDir(),
		Cores:         1,
		BlockDuration: time.Minute,
		BlockBytes:    1 << 20,
		MaxBytes:      4 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	buf := gopacket.NewSerializeBuffer()
	err = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
		&layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
			DstMAC:       net.HardwareAddr{0x01, 0x00, 0x5e, 0, 0, 251},
			EthernetType: layers.EthernetTypeIPv4,
		},
		&layers.IPv4{
			Version:  4,
			TTL:      1,
			Protocol: layers.IPProtocolIGMP,
			SrcIP:    net.IP{10, 0, 0, 1},
			DstIP:    net.IP{224, 0, 0, 251},
		},
		gopacket.Payload([]byte{0x16, 0x00, 0x09, 0xfb, 224, 0, 0, 251}),
	)
	if err != nil {
		t.Fatal(err)
	}
	pkt := buf.Bytes()
	if err := ps.WritePacket(0, gopacket.CaptureInfo{
		Timestamp:     time.Now().UTC(),
		CaptureLength: len(pkt),
		Length:        len(pkt),
	}, layers.LinkTypeEthernet, pkt); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(ServerConfig{PCAP: ps})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows/pcap?src_ip=10.0.0.1&dst_ip=224.0.0.251&transport=igmp", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/flows/pcap?transport=igmp status = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestFlowTransportFilterNormalization(t *testing.T) {
	where, params, err := buildFlowWhere(FlowFilter{Transport: "icmpv6"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "transport") || params["transport"] != "icmp6" {
		t.Errorf("buildFlowWhere(icmpv6) = %q %v, want transport=icmp6", where, params)
	}

	where, params, err = buildFlowWhere(FlowFilter{Transport: "rsvp"})
	if err != nil {
		t.Fatal(err)
	}
	if params["transport"] != "rsvp" || params["transport_alt"] != "46" {
		t.Errorf("buildFlowWhere(rsvp) = %q %v, want rsvp and 46", where, params)
	}

	store := NewMockStore(time.Now())
	store.flows = []Flow{
		{CommunityID: "1:icmp6", Transport: "icmp6", SrcIP: "2001:db8::1", DstIP: "2001:db8::2"},
		{CommunityID: "1:rsvp-named", Transport: "rsvp", SrcIP: "10.0.0.1", DstIP: "10.0.0.2"},
		{CommunityID: "1:rsvp-num", Transport: "46", SrcIP: "10.0.0.3", DstIP: "10.0.0.4"},
	}
	for _, tc := range []struct {
		filter string
		want   int
	}{
		{"icmpv6", 1},
		{"icmp6", 1},
		{"rsvp", 2},
		{"46", 2},
	} {
		page, err := store.QueryFlows(context.Background(), FlowFilter{Transport: tc.filter, Page: 1, PageSize: 10})
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != tc.want {
			t.Errorf("QueryFlows(transport=%q) total = %d, want %d", tc.filter, page.Total, tc.want)
		}
	}
}
