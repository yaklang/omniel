package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/pipeline"
)

// ServerConfig wires the data backends and optional embedded web assets.
type ServerConfig struct {
	ManagedProbe bool
	Store        Store
	PCAP         PCAPExporter // Accepts *pcapstore.Store directly.
	Stats        StatsProvider
	WebFS        fs.FS  // Embedded SPA bundle (web.DistFS); nil disables UI serving.
	BackendName  string // Informational label exposed by /api/v1/health.
	// Assets serves /api/v1/assets (internal/asset); nil disables it, which
	// /api/v1/health reports as assets_enabled.
	Assets http.Handler
	// Files serves /api/v1/files (internal/files); nil disables it.
	Files http.Handler
}

// Server serves Omniel's REST API and embedded single-page Web UI.
type Server struct {
	managedProbe bool
	store        Store
	pcap         PCAPExporter
	stats        StatsProvider
	webFS        fs.FS
	backendName  string
	mux          *http.ServeMux
	assets       http.Handler
	files        http.Handler
}

// NewServer constructs an HTTP server handler from cfg.
// If Store is nil, NewMockStore is used. If PCAP is nil, SyntheticPCAPExporter is used.
func NewServer(cfg ServerConfig) *Server {
	store := cfg.Store
	backendName := cfg.BackendName
	if store == nil {
		store = NewMockStore(time.Now().UTC())
		if backendName == "" {
			backendName = "mock"
		}
	} else if backendName == "" {
		if _, ok := store.(*ClickHouseStore); ok {
			backendName = "clickhouse"
		} else if _, ok := store.(*MockStore); ok {
			backendName = "mock"
		} else {
			backendName = "custom"
		}
	}

	pcapExporter := cfg.PCAP
	if pcapExporter == nil {
		pcapExporter = &SyntheticPCAPExporter{Store: store}
	}

	s := &Server{
		managedProbe: cfg.ManagedProbe,
		store:        store,
		pcap:         pcapExporter,
		stats:        cfg.Stats,
		webFS:        cfg.WebFS,
		backendName:  backendName,
		mux:          http.NewServeMux(),
		assets:       cfg.Assets,
		files:        cfg.Files,
	}
	s.registerRoutes()
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, EscapeFlowID(r))
}

// EscapeFlowID returns r with the slashes of a raw Community ID in
// /api/v1/flows/{id} percent-encoded. The ID is base64 and may hold "//",
// which http.ServeMux would otherwise collapse and redirect. Every mux in
// front of the API needs it; other requests are returned unchanged.
func EscapeFlowID(r *http.Request) *http.Request {
	const prefix = "/api/v1/flows/"
	id, ok := strings.CutPrefix(r.URL.EscapedPath(), prefix)
	if !ok || !strings.Contains(id, "//") || !strings.HasPrefix(r.URL.Path, prefix+"1:") {
		return r
	}
	u := *r.URL
	u.RawPath = prefix + strings.ReplaceAll(id, "/", "%2F")
	r2 := *r
	r2.URL = &u
	return &r2
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/overview", s.handleOverview)
	s.mux.HandleFunc("GET /api/v1/flows", s.handleListFlows)
	s.mux.HandleFunc("GET /api/v1/flows/detail", s.handleFlowDetail)
	s.mux.HandleFunc("GET /api/v1/flows/pcap", s.handleFlowPCAP)
	s.mux.HandleFunc("GET /api/v1/flows/{id...}", s.handleFlowDetailByPath)
	s.mux.HandleFunc("GET /api/v1/protocols", s.handleListProtocols)
	s.mux.HandleFunc("GET /api/v1/alerts", s.handleListAlerts)
	if s.assets != nil {
		s.mux.Handle("/api/v1/assets", s.assets)
		s.mux.Handle("/api/v1/assets/", s.assets)
	}
	if s.files != nil {
		s.mux.Handle("/api/v1/files", s.files)
		s.mux.Handle("/api/v1/files/", s.files)
	}
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "unknown API endpoint")
	})

	if s.webFS != nil {
		s.mux.Handle("/", s.spaHandler(s.webFS))
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	result := map[string]any{"status": "ok", "backend": s.backendName, "assets_enabled": s.assets != nil}
	if s.managedProbe {
		result["managed_probe"] = true
	}
	code := http.StatusOK
	if err := s.store.Health(r.Context()); err != nil {
		result["status"] = "degraded"
		result["error"] = err.Error()
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, result)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	win, err := parseWindow(r.URL.Query().Get("window"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ov, err := s.store.QueryOverview(r.Context(), win)
	if err != nil {
		if s.stats == nil {
			writeStoreError(w, err)
			return
		}
		// Live counters stay useful while the store is down.
		ov = Overview{
			Window: win.String(), GeneratedAtNs: time.Now().UnixNano(), Error: err.Error(),
			Metrics:  LiveMetrics{AlertsBySeverity: emptySeverityCounts()},
			Timeline: []TimelinePoint{}, Protocols: []ProtocolStat{}, RecentAlerts: []Alert{}, TopFlows: []Flow{},
		}
	}
	if s.stats != nil {
		if snap, err := s.stats.LiveSnapshot(r.Context()); err == nil && snap != nil {
			ov.Metrics.BPS = snap.BPS
			ov.Metrics.PPS = snap.PPS
			ov.Metrics.ActiveFlows = snap.ActiveFlows
			ov.Metrics.DroppedPackets = snap.DroppedPackets
			ov.Metrics.DropRate = snap.DropRate
			if snap.CaptureCores > 0 {
				ov.Metrics.CaptureCores = snap.CaptureCores
			}
		}
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleListFlows(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startNs, err := parseOptionalTimeNs(q.Get("start_ns"), q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid start time: "+err.Error())
		return
	}
	endNs, err := parseOptionalTimeNs(q.Get("end_ns"), q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid end time: "+err.Error())
		return
	}
	port, err := parseOptionalPort(q.Get("port"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid port: "+err.Error())
		return
	}
	srcPort, err := parseOptionalPort(q.Get("src_port"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid src_port: "+err.Error())
		return
	}
	dstPort, err := parseOptionalPort(q.Get("dst_port"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid dst_port: "+err.Error())
		return
	}

	f := FlowFilter{
		StartNs:     startNs,
		EndNs:       endNs,
		IP:          strings.TrimSpace(q.Get("ip")),
		SrcIP:       strings.TrimSpace(q.Get("src_ip")),
		DstIP:       strings.TrimSpace(q.Get("dst_ip")),
		Port:        port,
		SrcPort:     srcPort,
		DstPort:     dstPort,
		Protocol:    strings.TrimSpace(q.Get("protocol")),
		Transport:   strings.TrimSpace(q.Get("transport")),
		CommunityID: strings.TrimSpace(q.Get("community_id")),
		Query:       strings.TrimSpace(q.Get("q")),
		SortBy:      strings.TrimSpace(q.Get("sort")),
		SortOrder:   strings.TrimSpace(q.Get("order")),
		Page:        parsePositiveInt(q.Get("page"), 1),
		PageSize:    parsePositiveInt(q.Get("page_size"), 25),
	}

	res, err := s.store.QueryFlows(r.Context(), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFlowDetail(w http.ResponseWriter, r *http.Request) {
	s.flowDetail(w, r, r.URL.Query().Get("community_id"))
}

func (s *Server) handleFlowDetailByPath(w http.ResponseWriter, r *http.Request) {
	// Community ID v1 uses standard base64 which may contain '/'.
	// Accept either raw path wildcard or URL-encoded single segment.
	raw := r.PathValue("id")
	if decoded, err := url.PathUnescape(raw); err == nil {
		raw = decoded
	}
	s.flowDetail(w, r, raw)
}

func (s *Server) flowDetail(w http.ResponseWriter, r *http.Request, id string) {
	cid := strings.TrimSpace(id)
	if cid == "" {
		writeError(w, http.StatusBadRequest, "community_id is required")
		return
	}
	var detail *FlowDetail
	var err error
	if probe := r.URL.Query().Get("probe"); probe != "" {
		store, ok := s.store.(interface {
			GetFlowOnProbe(context.Context, string, string) (*FlowDetail, error)
		})
		if !ok {
			writeStoreError(w, ErrInvalidQuery)
			return
		}
		detail, err = store.GetFlowOnProbe(r.Context(), cid, probe)
	} else {
		detail, err = s.store.GetFlow(r.Context(), cid)
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleFlowPCAP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startNs, err := parseOptionalTimeNs(q.Get("start_ns"), q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid start time: "+err.Error())
		return
	}
	endNs, err := parseOptionalTimeNs(q.Get("end_ns"), q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid end time: "+err.Error())
		return
	}
	if endNs != 0 && endNs < startNs {
		writeError(w, http.StatusBadRequest, "end_ns must be >= start_ns")
		return
	}

	cid := strings.TrimSpace(q.Get("community_id"))
	srcIPRaw := strings.TrimSpace(q.Get("src_ip"))
	dstIPRaw := strings.TrimSpace(q.Get("dst_ip"))

	vlan, err := parseOptionalVLAN(q.Get("vlan"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid vlan: "+err.Error())
		return
	}

	pq := pcapstore.Query{
		StartNs: startNs,
		EndNs:   endNs,
		VLAN:    vlan,
	}

	switch {
	case cid != "" && (srcIPRaw != "" || dstIPRaw != ""):
		writeError(w, http.StatusBadRequest, "specify either community_id or 5-tuple, not both")
		return
	case cid != "":
		pq.CommunityID = cid
	case srcIPRaw != "" && dstIPRaw != "":
		srcAddr, err := netip.ParseAddr(srcIPRaw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid src_ip: "+err.Error())
			return
		}
		dstAddr, err := netip.ParseAddr(dstIPRaw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid dst_ip: "+err.Error())
			return
		}
		srcPort, err := parseOptionalPort(q.Get("src_port"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid src_port: "+err.Error())
			return
		}
		dstPort, err := parseOptionalPort(q.Get("dst_port"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid dst_port: "+err.Error())
			return
		}
		protoRaw := strings.TrimSpace(q.Get("transport"))
		if protoRaw == "" {
			protoRaw = strings.TrimSpace(q.Get("protocol"))
		}
		protoNum, err := parseIPProto(protoRaw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		pq.Tuple = &pcapstore.Tuple{
			SrcIP:    srcAddr.Unmap(),
			DstIP:    dstAddr.Unmap(),
			SrcPort:  srcPort,
			DstPort:  dstPort,
			Protocol: protoNum,
		}
	default:
		writeError(w, http.StatusBadRequest, "community_id or src_ip+dst_ip tuple is required")
		return
	}

	export := s.pcap.Export
	if probe := q.Get("probe"); probe != "" {
		exporter, ok := s.pcap.(interface {
			ExportFrom(context.Context, string, io.Writer, pcapstore.Query) error
		})
		if !ok {
			writeStoreError(w, ErrInvalidQuery)
			return
		}
		export = func(ctx context.Context, dst io.Writer, q pcapstore.Query) error {
			return exporter.ExportFrom(ctx, probe, dst, q)
		}
	}

	pw := &pcapResponseWriter{
		w:           w,
		rc:          http.NewResponseController(w),
		filename:    safePCAPFilename(pq),
		writeBudget: pcapWriteTimeout,
	}
	if err := export(r.Context(), pw, pq); err != nil {
		if pw.started {
			// The 200 is already sent. Abort the connection so the client
			// cannot take the truncated capture for a complete one.
			panic(http.ErrAbortHandler)
		}
		pw.setDeadline()
		writeStoreError(w, err)
		_ = pw.finish(r)
		return
	}
	// pcapstore.Export emits a 24-byte header-only PCAP when no packets match;
	// turn empty matches into a clean 404 JSON response.
	if !pw.started {
		pw.setDeadline()
		writeError(w, http.StatusNotFound, "no packets matched query")
		_ = pw.finish(r)
		return
	}
	if err := pw.finish(r); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) handleListProtocols(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startNs, err := parseOptionalTimeNs(q.Get("start_ns"), q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid start time: "+err.Error())
		return
	}
	endNs, err := parseOptionalTimeNs(q.Get("end_ns"), q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid end time: "+err.Error())
		return
	}

	f := ProtocolFilter{
		StartNs:     startNs,
		EndNs:       endNs,
		Protocol:    strings.TrimSpace(q.Get("protocol")),
		CommunityID: strings.TrimSpace(q.Get("community_id")),
		IP:          strings.TrimSpace(q.Get("ip")),
		Query:       strings.TrimSpace(q.Get("q")),
		Page:        parsePositiveInt(q.Get("page"), 1),
		PageSize:    parsePositiveInt(q.Get("page_size"), 25),
	}
	res, err := s.store.QueryProtocols(r.Context(), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startNs, err := parseOptionalTimeNs(q.Get("start_ns"), q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid start time: "+err.Error())
		return
	}
	endNs, err := parseOptionalTimeNs(q.Get("end_ns"), q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid end time: "+err.Error())
		return
	}

	f := AlertFilter{
		StartNs:     startNs,
		EndNs:       endNs,
		Severity:    strings.TrimSpace(q.Get("severity")),
		CommunityID: strings.TrimSpace(q.Get("community_id")),
		IP:          strings.TrimSpace(q.Get("ip")),
		Source:      strings.TrimSpace(q.Get("source")),
		Category:    strings.TrimSpace(q.Get("category")),
		Query:       strings.TrimSpace(q.Get("q")),
		Page:        parsePositiveInt(q.Get("page"), 1),
		PageSize:    parsePositiveInt(q.Get("page_size"), 25),
	}
	res, err := s.store.QueryAlerts(r.Context(), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) spaHandler(assets fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if clean == "" {
			clean = "index.html"
		}
		if f, err := assets.Open(clean); err == nil {
			stat, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !stat.IsDir() {
				if strings.HasPrefix(clean, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		// SPA client-side route fallback to index.html.
		indexBytes, err := fs.ReadFile(assets, "index.html")
		if err != nil {
			http.Error(w, "web UI bundle not built", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrInvalidQuery), errors.Is(err, pcapstore.ErrInvalidQuery):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, pcapstore.ErrEvicted):
		writeError(w, http.StatusGone, err.Error())
	case errors.Is(err, pcapstore.ErrMixedLinks):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func parseWindow(raw string) (time.Duration, error) {
	window := strings.ToLower(strings.TrimSpace(raw))
	switch window {
	case "", "1h":
		return time.Hour, nil
	case "15m":
		return 15 * time.Minute, nil
	case "6h":
		return 6 * time.Hour, nil
	case "24h":
		return 24 * time.Hour, nil
	default:
		d, err := time.ParseDuration(window)
		if err != nil || d <= 0 || d > 7*24*time.Hour {
			return 0, fmt.Errorf("invalid window %q (allowed: 15m, 1h, 6h, 24h)", raw)
		}
		return d, nil
	}
}

func parseOptionalTimeNs(primary, fallback string) (int64, error) {
	raw := strings.TrimSpace(primary)
	if raw == "" {
		raw = strings.TrimSpace(fallback)
	}
	if raw == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n < 0 {
			return 0, errors.New("negative timestamp")
		}
		return n, nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return 0, fmt.Errorf("expected Unix nanoseconds or RFC3339, got %q", raw)
	}
	if t.Before(time.Unix(0, 0)) || t.After(time.Unix(0, math.MaxInt64)) {
		return 0, fmt.Errorf("timestamp out of range: %q", raw)
	}
	return t.UTC().UnixNano(), nil
}

func parseOptionalPort(raw string) (uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("port out of range: %q", raw)
	}
	return uint16(v), nil
}

func parseOptionalVLAN(raw string) (*uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.ParseUint(raw, 10, 12)
	if err != nil {
		return nil, fmt.Errorf("VLAN ID out of range: %q", raw)
	}
	id := uint16(v)
	return &id, nil
}

func parsePositiveInt(raw string, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v <= 0 {
		return def
	}
	return v
}

func parseIPProto(raw string) (uint8, error) {
	if raw == "" {
		return 6, nil // default TCP
	}
	if n := pipeline.IPProtocol(raw); n != 0 {
		return uint8(n), nil
	}
	v, err := strconv.ParseUint(raw, 10, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid transport/protocol %q", raw)
	}
	return uint8(v), nil
}

func safePCAPFilename(q pcapstore.Query) string {
	base := q.CommunityID
	if base == "" && q.Tuple != nil {
		base = fmt.Sprintf("%s_%s", q.Tuple.SrcIP, q.Tuple.DstIP)
	}
	var b strings.Builder
	for _, ch := range base {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' {
			b.WriteRune(ch)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = "capture"
	}
	return "omniel-" + out + ".pcap"
}

const pcapGlobalHeaderLen = 24

// pcapWriteTimeout bounds how long a PCAP stream write may block waiting on a
// client before the export is aborted and its block file descriptors released.
var pcapWriteTimeout = 30 * time.Second

// pcapResponseWriter buffers the 24-byte libpcap global header until at least
// one packet byte arrives. This lets empty header-only exports from pcapstore
// cleanly return HTTP 404 JSON, and ErrEvicted/ErrInvalidQuery return 410/400
// JSON, while streaming all matching packets without buffering the payload.
type pcapResponseWriter struct {
	w           http.ResponseWriter
	rc          *http.ResponseController
	filename    string
	writeBudget time.Duration
	nextRefresh time.Time
	hdr         [pcapGlobalHeaderLen]byte
	hdrLen      int
	started     bool
}

func (p *pcapResponseWriter) setDeadline() {
	if p.writeBudget <= 0 || p.rc == nil {
		return
	}
	now := time.Now()
	_ = p.rc.SetWriteDeadline(now.Add(p.writeBudget))
	p.nextRefresh = now.Add(p.writeBudget / 4)
}

func (p *pcapResponseWriter) refreshDeadline() {
	if p.writeBudget <= 0 || p.rc == nil {
		return
	}
	now := time.Now()
	if !p.nextRefresh.IsZero() && now.Before(p.nextRefresh) {
		return
	}
	_ = p.rc.SetWriteDeadline(now.Add(p.writeBudget))
	p.nextRefresh = now.Add(p.writeBudget / 4)
}

func (p *pcapResponseWriter) flush() error {
	if p.rc == nil {
		return nil
	}
	if p.writeBudget > 0 {
		_ = p.rc.SetWriteDeadline(time.Now().Add(p.writeBudget))
	}
	if err := p.rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func (p *pcapResponseWriter) finish(r *http.Request) error {
	if err := p.flush(); err != nil {
		return err
	}
	if srv, ok := r.Context().Value(http.ServerContextKey).(*http.Server); !ok || srv.WriteTimeout == 0 {
		_ = p.rc.SetWriteDeadline(time.Time{})
	}
	return nil
}

func (p *pcapResponseWriter) Write(b []byte) (int, error) {
	if p.started {
		p.refreshDeadline()
		return p.w.Write(b)
	}
	total := len(b)
	if p.hdrLen < pcapGlobalHeaderLen {
		n := copy(p.hdr[p.hdrLen:], b)
		p.hdrLen += n
		b = b[n:]
		if len(b) == 0 {
			return total, nil
		}
	}
	// First packet byte arrived: commit HTTP PCAP headers, flush header + payload.
	p.started = true
	p.refreshDeadline()
	p.w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	p.w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, p.filename))
	p.w.Header().Set("X-Content-Type-Options", "nosniff")
	p.w.WriteHeader(http.StatusOK)
	if _, err := p.w.Write(p.hdr[:p.hdrLen]); err != nil {
		return 0, err
	}
	if _, err := p.w.Write(b); err != nil {
		return 0, err
	}
	return total, nil
}
