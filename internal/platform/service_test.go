package platform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/auth"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/intel"
	"github.com/yaklang/omniel/internal/pipeline"
)

const testOrigin = "https://example.com"
const fakeToken = "FAKE-platform-token"
const testGroup = "00000000-0000-4000-8000-000000000001"

func fakeSettings(product string) settings {
	raw, _ := json.Marshal(header{testOrigin, product, []string{"alerts", "intel", "lookup"}})
	enc := base64.RawURLEncoding.EncodeToString
	return settings{URL: testOrigin, Name: "test", Least: 3, LookupURL: "https://sensor.example", Code: "oxl1." + enc(raw) + "." + testGroup + "." + enc(bytes.Repeat([]byte("FAKE"), 8))}
}

type fakePlatform struct {
	t       *testing.T
	mu      sync.Mutex
	mode    int
	calls   int
	token   string
	batches [][]byte
}

func (p *fakePlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	path := strings.TrimPrefix(r.URL.Path, "/api/integration/v1/")
	if path == "link" {
		if r.Header.Get("Authorization") != "" {
			p.t.Error("authorization on exchange")
		}
		var body struct {
			Product, Name, Code string
			Lookup              struct{ Token, URL string }
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Product != "ndr" || body.Code == "" || body.Lookup.Token == "" {
			p.t.Error("invalid exchange")
		}
		p.token = body.Lookup.Token
		if p.mode == 401 || p.mode == 302 {
			w.Header().Set("Location", testOrigin+"/redirect")
			write(w, p.mode, object{"error": fakeToken})
			return
		}
		write(w, 200, object{"platformUrl": testOrigin, "group": object{"id": testGroup, "name": "test"},
			"grants": []object{{"capabilities": []string{"alerts", "intel"}, "scopes": []string{"events:write", "intel:read"}, "integrationId": testGroup, "token": fakeToken, "expiresAt": time.Now().Add(time.Hour)}}, "lookup": object{"status": "pending"}})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+fakeToken {
		p.t.Error("wrong identity")
	}
	switch path {
	case "intel":
		_, _ = io.WriteString(w, "type,value,source,confidence,tags,expires\nip,192.0.2.7,openxdr:manual,,severity:4,\n")
	case "events":
		b, _ := io.ReadAll(r.Body)
		p.batches = append(p.batches, b)
		if p.mode != 0 {
			write(w, p.mode, object{"error": fakeToken})
			return
		}
		var ack []object
		for i, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			ack = append(ack, object{"line": i + 1, "id": uuid.NewSHA1(uuid.Nil, line).String()})
		}
		write(w, 202, object{"events": ack})
	case "events/dispositions":
		var req struct{ IDs []string }
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.IDs) == 0 {
			p.t.Error("missing ids")
			return
		}
		write(w, 200, object{"items": []object{{"id": req.IDs[0], "status": "stored", "block": object{"state": "active", "verify": "blocked"}}}})
	default:
		p.t.Error("unexpected request")
	}
}

func fakeClient(t *testing.T, p http.Handler) *http.Client {
	t.Helper()
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	c, err := client()
	if err != nil {
		t.Fatal(err)
	}
	tr := c.Transport.(*http.Transport)
	tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "example.com:443" {
			t.Error("unexpected address")
		}
		return new(net.Dialer).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	return c
}

func TestExchangeFailureAndKeyLoss(t *testing.T) {
	dir := t.TempDir()
	store := &memoryStore{}
	s := New(dir, "test", true, store, nil, nil)
	p := &fakePlatform{t: t}
	s.client = fakeClient(t, p)
	ctx := context.Background()
	s.poll(ctx)
	if files, _ := os.ReadDir(dir); len(files) != 0 || p.calls != 0 {
		t.Fatal("disabled link touched storage or network")
	}
	if err := s.change(ctx, "link", fakeSettings("other")); !errors.Is(err, errCode) || p.calls != 0 {
		t.Fatal("wrong product accepted")
	}
	in := fakeSettings("ndr")
	for _, mode := range []int{401, 302} {
		p.mode = mode
		want := errCode
		if mode == 302 {
			want = errConnect
		}
		if err := s.change(ctx, "link", in); err != want || s.lookup.Load() != nil || strings.Contains(err.Error(), fakeToken) {
			t.Fatal("bad exchange")
		}
	}
	if p.calls != 2 {
		t.Fatal("followed redirect")
	}
	p.mode = 0
	previous := p.token
	if err := s.change(ctx, "link", in); err != nil {
		t.Fatal(err)
	}
	if s.lookup.Load() == nil || *s.lookup.Load() != p.token || p.token == previous {
		t.Fatal("lookup token was not rotated")
	}
	file := filepath.Join(dir, "link.json")
	key := filepath.Join(dir, "link.key")
	before, _ := os.ReadFile(file)
	if bytes.Contains(before, []byte(fakeToken)) || bytes.Contains(before, []byte(in.Code)) || bytes.Contains(before, []byte(p.token)) {
		t.Fatal("plaintext settings")
	}
	for _, path := range []string{file, key} {
		if fi, e := os.Stat(path); e != nil || fi.Mode().Perm() != 0600 {
			t.Fatal("file permissions")
		}
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		s = New(dir, "test", true, store, nil, nil)
		s.poll(ctx)
		if !s.broken || s.status.Enabled || s.lookup.Load() != nil || s.status.Error == "" {
			t.Fatal("key loss did not disable link")
		}
		if i == 0 {
			if _, err := os.Stat(key); !os.IsNotExist(err) {
				t.Fatal("key regenerated")
			}
		}
		if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
		t.Fatal("overwrote settings")
	}
}

func TestRetryRestartAndLateAlerts(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Add(-time.Minute)
	a := api.Alert{Type: "alert", Source: "rule", SignatureID: 7, Signature: "test", SeverityNum: 1, TimestampNs: now.UnixNano(), SrcIP: "8.8.8.8", DstIP: "192.0.2.1", Transport: "tcp", SrcPort: 54000, CommunityID: "test"}
	evidence := a
	evidence.SeverityNum = 3
	evidence.SrcPort++
	duplicate := evidence
	duplicate.SrcPort++
	store := &memoryStore{alerts: []api.Alert{a, a, evidence, duplicate}}
	p := &fakePlatform{t: t}
	client := fakeClient(t, p)
	open := func() *Service {
		s := New(dir, "test", true, store, new(intel.Engine).AttachPlatform(), nil)
		s.client = client
		return s
	}
	ctx := context.Background()
	s := open()
	if err := s.change(ctx, "link", fakeSettings("ndr")); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	orig := slog.Default()
	defer slog.SetDefault(orig)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	p.mode = 503
	s.poll(ctx)
	if len(p.batches) != 1 || len(s.cur.Rows) != 0 || strings.Count(logs.String(), "level=WARN") != 1 || strings.Contains(logs.String(), fakeToken) {
		t.Fatal("failed round")
	}
	store.flows = []api.Flow{{SrcIP: a.SrcIP, SrcPort: a.SrcPort, TCPFlagsS2C: 0x1a}}
	late := a
	late.TimestampNs -= int64(time.Minute)
	store.alerts = append(store.alerts, late)
	p.mode = 0
	s = open()
	s.poll(ctx)
	s.poll(ctx)
	if len(p.batches) != 3 || !bytes.Equal(p.batches[0], p.batches[1]) || bytes.Count(p.batches[1], []byte("\n")) != 2 || len(s.cur.Rows) != 3 || s.status.Reporting.Count != 3 {
		t.Fatalf("replay mismatch: batches=%d rows=%d", len(p.batches), len(s.cur.Rows))
	}
	if s.status.Indicators != 1 || s.status.Verification != "blocked" {
		t.Fatal("missing indicators or verification")
	}
	view, _ := json.Marshal(s.status)
	state, _ := os.ReadFile(s.stateFile())
	for _, secret := range []string{fakeToken, p.token, fakeSettings("ndr").Code} {
		if bytes.Contains(view, []byte(secret)) || bytes.Contains(state, []byte(secret)) {
			t.Fatal("secret disclosed")
		}
	}
	late.TimestampNs++
	store.alerts = append(store.alerts, late)
	p.mode = 401
	s.poll(ctx)
	if s.status.Error != errExpired.Error() {
		t.Fatal("expired token not reported")
	}
	if err := s.change(ctx, "disable", settings{}); err != nil {
		t.Fatal(err)
	}
	calls := p.calls
	s = open()
	s.poll(ctx)
	if s.status.Enabled || s.lookup.Load() != nil || p.calls != calls {
		t.Fatal("disable did not survive restart")
	}
}

func TestDestinationPolicy(t *testing.T) {
	for _, raw := range []string{"http://example.com", "https://example.com/path", "https://user@platform.com", "https://example.com?", "https://localhost", "https://[::1]", "https://[::ffff:127.0.0.1]", "https://example.com#fragment"} {
		if origin(raw) {
			t.Error("invalid origin accepted")
		}
	}
	c, err := client()
	if err != nil {
		t.Fatal(err)
	}
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("unsafe client")
	}
	if conn, e := tr.DialContext(context.Background(), "tcp", "[::1]:443"); e == nil || !errors.Is(e, errConnect) {
		if conn != nil {
			conn.Close()
		}
		t.Fatal("dial control did not reject local destination")
	}
}

func TestAdminAndDowngrade(t *testing.T) {
	cfg := auth.DefaultConfig()
	cfg.Dir = t.TempDir()
	cfg.InitialAdminPassword = "FAKE-test-password"
	guard, err := auth.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	users := filepath.Join(cfg.Dir, "users.json")
	original, _ := os.ReadFile(users)
	s := New(cfg.Dir, "test", true, &memoryStore{}, nil, nil)
	p := &fakePlatform{t: t}
	s.client = fakeClient(t, p)
	h := s.Handler(guard, http.NotFoundHandler())
	request := func(method, path string, data object, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		b, _ := json.Marshal(data)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("X-Requested-With", "omniel")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want || strings.Contains(rec.Body.String(), fakeToken) {
			t.Fatalf("%s: got %d want %d", path, rec.Code, want)
		}
		return rec
	}
	login := func(user string) *http.Cookie {
		r := request("POST", "/api/v1/auth/login", object{"username": user, "password": cfg.InitialAdminPassword}, nil, 200)
		return r.Result().Cookies()[0]
	}
	admin := login("admin")
	in := fakeSettings("ndr")
	body := object{"action": "link", "code": in.Code, "url": in.URL, "name": "test", "least": 3, "lookupUrl": in.LookupURL}
	if err := os.WriteFile(s.stateFile(), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	first := request("POST", "/api/v1/platform", body, admin, 200)
	second := request("GET", "/api/v1/platform", nil, admin, 200)
	const notice = "上报记录损坏，已重新开始"
	if !strings.Contains(first.Body.String(), notice) || strings.Contains(second.Body.String(), notice) {
		t.Fatal("recovery notice should appear once")
	}
	if b, _ := os.ReadFile(users); !bytes.Equal(original, b) {
		t.Fatal("modified user records")
	}
	request("POST", "/api/v1/auth/users", object{"name": "reader", "role": "analyst", "password": cfg.InitialAdminPassword}, admin, 201)
	analyst := login("reader")
	request("POST", "/api/v1/platform", body, analyst, 403)
	request("GET", "/api/v1/platform", nil, analyst, 403)
	guard.Close()
	audit, _ := os.ReadFile(filepath.Join(cfg.Dir, "audit.log"))
	if !bytes.Contains(audit, []byte("platform_update")) || bytes.Contains(audit, []byte(in.Code)) || bytes.Contains(audit, []byte(p.token)) {
		t.Fatal("unsafe or missing audit record")
	}
	old, err := auth.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	h = old.Handler(http.NotFoundHandler())
	request("GET", "/api/v1/auth/me", nil, login("admin"), 200)
}

type capturedAlerts chan struct{}

func (c capturedAlerts) WriteAlert(*detect.Alert) error {
	c <- struct{}{}
	return nil
}

func TestSlowPlatformDoesNotBlockCapture(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(503)
	}))
	defer srv.Close()
	defer close(release)
	sink := make(capturedAlerts, 1)
	engine, err := intel.New(nil, sink)
	if err != nil {
		t.Fatal(err)
	}
	feed := engine.AttachPlatform()
	s := New(t.TempDir(), "test", true, &memoryStore{}, feed, nil)
	s.client = srv.Client()
	s.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	if err := s.activate(config{PlatformURL: testOrigin, Grants: []grant{{Token: fakeToken, Capabilities: []string{"intel"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Replace([]byte("type,value,source,confidence,tags,expires\nip,192.0.2.1,openxdr:manual,,severity:4,\n")); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); s.poll(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("platform request not received")
	}
	go func() { _ = engine.WriteFlow(0, &pipeline.FlowRecord{SrcIP: "192.0.2.1"}) }()
	select {
	case <-sink:
	case <-time.After(time.Second):
		t.Fatal("capture stalled")
	}
	select {
	case <-done:
		t.Fatal("expected an in-flight request")
	default:
	}
}

func TestManualOverrideAndExternalKey(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(t.TempDir(), "test.key")
	t.Setenv("OMNIEL_LINK_KEY_FILE", key)
	if err := os.WriteFile(key, bytes.Repeat([]byte("FAKE"), 8), 0600); err != nil {
		t.Fatal(err)
	}
	s := New(dir, "test", true, &memoryStore{}, nil, nil)
	s.client = fakeClient(t, &fakePlatform{t: t})
	if err := s.change(context.Background(), "link", fakeSettings("ndr")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "link.key")); !os.IsNotExist(err) {
		t.Fatal("unexpected local key")
	}
	if s = New(dir, "test", true, &memoryStore{}, nil, nil); !s.status.Enabled {
		t.Fatal("external key unavailable")
	}
	file := filepath.Join(t.TempDir(), "test.token")
	if err := os.WriteFile(file, []byte(fakeToken), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OMNIEL_OPENXDR_URL", "https://other.example")
	t.Setenv("OMNIEL_OPENXDR_ALERTS_TOKEN_FILE", file)
	s = New(dir, "test", true, &memoryStore{}, nil, nil)
	if !s.status.Managed || s.status.URL != "https://other.example" || s.status.Intel || s.lookup.Load() != nil {
		t.Fatal("override ignored")
	}
	if s.change(context.Background(), "disable", settings{}) == nil {
		t.Fatal("deployment was editable")
	}
	t.Setenv("OMNIEL_OPENXDR_LOOKUP_TOKEN_FILE", file)
	if s = New(dir, "test", true, &memoryStore{}, nil, nil); !s.broken {
		t.Fatal("shared token accepted")
	}
}

func TestBurstClockAndBacklog(t *testing.T) {
	now := time.Now().UTC()
	m := &memoryStore{}
	for n := 0; n < 450; n++ {
		m.alerts = append(m.alerts, api.Alert{Type: "alert", Source: "rule", Signature: "test", SeverityNum: 1, TimestampNs: now.Add(-time.Minute).UnixNano(), SrcPort: uint16(40000 + n)})
	}
	s := New(t.TempDir(), "test", true, m, nil, nil)
	p := &fakePlatform{t: t}
	s.client = fakeClient(t, p)
	if err := s.change(context.Background(), "link", fakeSettings("ndr")); err != nil {
		t.Fatal(err)
	}
	s.cur.Through = now.Add(time.Hour).UnixNano()
	s.poll(context.Background())
	s.poll(context.Background())
	if s.status.Reporting.Count != 450 || len(s.cur.Rows) != 200 || s.cur.Through > time.Now().UnixNano() {
		t.Fatal("burst or clock rollback lost progress")
	}
	s.cur.Through = now.Add(-9 * 24 * time.Hour).UnixNano()
	m.alerts = []api.Alert{{Type: "alert", TimestampNs: now.Add(-8 * 24 * time.Hour).UnixNano()}, {Type: "alert", TimestampNs: now.Add(-5 * 24 * time.Hour).UnixNano()}}
	s.poll(context.Background())
	if s.status.Reporting.Count != 451 || s.status.Error == "" {
		t.Fatal("backlog was not bounded")
	}
}

// Alerts stored long after their time are still reported, once, if the store
// was known to be behind.
func TestAlertsStoredLate(t *testing.T) {
	now := time.Now()
	alert := func(age time.Duration, port uint16) api.Alert {
		return api.Alert{Type: "alert", Source: "suricata", SignatureID: 7, Signature: "test", SeverityNum: 1, TimestampNs: now.Add(-age).UnixNano(), SrcIP: "8.8.8.8", DstIP: "192.0.2.1", Transport: "tcp", SrcPort: port, CommunityID: "test"}
	}
	store := &memoryStore{alerts: []api.Alert{alert(2*time.Hour, 1)}}
	p := &fakePlatform{t: t}
	s := New(t.TempDir(), "test", true, store, new(intel.Engine).AttachPlatform(), nil)
	s.client = fakeClient(t, p)
	if err := s.change(context.Background(), "link", fakeSettings("ndr")); err != nil {
		t.Fatal(err)
	}
	s.cur.Through = now.Add(-2 * time.Hour).UnixNano()
	var until time.Time
	s.AlertsUntil = func() time.Time { return until }
	check := func(want int) {
		t.Helper()
		s.poll(context.Background())
		sent := 0
		for _, b := range p.batches {
			sent += bytes.Count(b, []byte("\n"))
		}
		if s.status.Error != "" || sent != want {
			t.Fatalf("sent %d alerts, want %d, error %q", sent, want, s.status.Error)
		}
	}
	check(0) // not known yet
	until = now.Add(-2 * time.Hour)
	check(1)
	store.alerts = append(store.alerts, alert(time.Hour, 2), alert(time.Minute, 3))
	check(1)
	until = now
	check(3)
	check(3)
}
