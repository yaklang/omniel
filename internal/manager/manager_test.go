package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/yaklang/omniel/internal/agent"
	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/pcapstore"
)

const testToken = "0123456789abcdef-token"

type fakeNode struct {
	mu      sync.Mutex
	applied []agent.ManagedConfig
	pcap    []byte
	err     error
	query   pcapstore.Query // last one exported
}

func (f *fakeNode) Status(context.Context) agent.Heartbeat {
	return agent.Heartbeat{Version: "test", Interface: "eth9", PPS: 1000, Cores: []agent.CoreStats{{Core: 0, Packets: 5}}}
}

func (f *fakeNode) Apply(mc agent.ManagedConfig) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, mc)
	return []string{"capture.cores"}, nil
}

func (f *fakeNode) ExportPCAP(_ context.Context, dst io.Writer, q pcapstore.Query) error {
	f.mu.Lock()
	err := f.err
	f.query = q
	f.mu.Unlock()
	if err != nil {
		return err
	}
	_, err = dst.Write(f.pcap)
	return err
}

func (f *fakeNode) lastApplied() agent.ManagedConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.applied) == 0 {
		return agent.ManagedConfig{}
	}
	return f.applied[len(f.applied)-1]
}

func startManager(t *testing.T) (*Manager, string, *http.ServeMux) {
	t.Helper()
	m, err := New(Config{StateDir: t.TempDir(), EnrollToken: testToken, TLSNames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	tc, err := m.AgentTLS()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(m.AgentHandler())
	srv.TLS = tc
	srv.StartTLS()
	t.Cleanup(srv.Close)
	mux := http.NewServeMux()
	m.RegisterAdmin(mux)
	return m, srv.URL, mux
}

func newAgent(t *testing.T, url, name, token, pin string) (*agent.Agent, error) {
	return agent.New(agent.Config{URL: url, Name: name, Token: token, CASHA256: pin, StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond})
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func adminDo(t *testing.T, mux *http.ServeMux, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

// vlanCapture is a capture of one frame tagged with vlan.
func vlanCapture(t *testing.T, vlan byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriterNanos(&buf)
	d := append(make([]byte, 12), 0x81, 0, 0, vlan, 8, 0)
	if err := errors.Join(w.WriteFileHeader(1<<18, layers.LinkTypeEthernet),
		w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(d), Length: len(d)}, d)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEnrollHeartbeatConfigAndPCAP(t *testing.T) {
	m, url, mux := startManager(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ag, err := newAgent(t, url, "p1", testToken, m.CAFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	mc, err := ag.Bootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mc.Version != 1 || !strings.Contains(mc.YAML, "database: omniel_probe_p1") {
		t.Fatalf("bootstrap config = %+v", mc)
	}
	ag.Applied(mc, nil, nil)

	node := &fakeNode{pcap: vlanCapture(t, 10)}
	done := make(chan struct{})
	go func() { ag.Run(ctx, node); close(done) }()
	defer func() { cancel(); <-done }()

	eventually(t, "heartbeat", func() bool {
		var probes []ProbeView
		json.Unmarshal(adminDo(t, mux, "GET", "/api/v1/fleet/probes", "").Body.Bytes(), &probes)
		return len(probes) == 1 && probes[0].Status == "online" && probes[0].Heartbeat.Interface == "eth9"
	})
	if len(m.fleet.kick) != 1 {
		t.Error("the first heartbeat did not ask for a fleet table sync")
	}

	// Global then probe scope: the probe overrides, the version grows.
	if rec := adminDo(t, mux, "PUT", "/api/v1/fleet/config/global", `{"yaml":"detect:\n  rules: false\ncapture:\n  bpf: tcp\n","note":"g"}`); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	if rec := adminDo(t, mux, "PUT", "/api/v1/fleet/config/p1", `{"yaml":"capture:\n  bpf: udp\n"}`); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	eventually(t, "config v3 applied", func() bool { return node.lastApplied().Version == 3 })
	got := node.lastApplied().YAML
	for _, want := range []string{"rules: false", "bpf: udp", "database: omniel_probe_p1"} {
		if !strings.Contains(got, want) {
			t.Errorf("effective config lacks %q:\n%s", want, got)
		}
	}
	eventually(t, "status reported", func() bool {
		var v ProbeView
		json.Unmarshal(adminDo(t, mux, "GET", "/api/v1/fleet/probes/p1", "").Body.Bytes(), &v)
		return v.Heartbeat != nil && v.Heartbeat.Config.Version == 3 && len(v.Heartbeat.Config.PendingRestart) == 1
	})

	// Invalid documents and reserved keys are refused.
	for _, body := range []string{`{"yaml":"a: [b"}`, `{"yaml":"manager:\n  url: x\n"}`, `{"yaml":"clickhouse:\n  database: x\n"}`} {
		if rec := adminDo(t, mux, "PUT", "/api/v1/fleet/config/global", body); rec.Code != 400 {
			t.Errorf("PUT %s = %d", body, rec.Code)
		}
	}

	// PCAP retrieval goes through the long poll.
	var buf bytes.Buffer
	var vlan uint16 = 10
	if err := m.ExportFrom(ctx, "p1", &buf, pcapstore.Query{CommunityID: "1:x", VLAN: &vlan}); err != nil || !bytes.Equal(buf.Bytes(), node.pcap) {
		t.Fatalf("export = %q, %v", buf.String(), err)
	}
	node.mu.Lock()
	if q := node.query; q.CommunityID != "1:x" || q.VLAN == nil || *q.VLAN != vlan {
		t.Errorf("probe got query %+v", q)
	}
	node.err = pcapstore.ErrEvicted
	node.mu.Unlock()
	if err := m.ExportFrom(ctx, "p1", &buf, pcapstore.Query{CommunityID: "1:x"}); !errors.Is(err, pcapstore.ErrEvicted) {
		t.Fatalf("export error = %v, want ErrEvicted", err)
	}
	if err := m.ExportFrom(ctx, "nope", &buf, pcapstore.Query{CommunityID: "1:x"}); err == nil {
		t.Fatal("export from unknown probe succeeded")
	}

	// A second enrollment under the same name is refused.
	ag2, _ := newAgent(t, url, "p1", testToken, m.CAFingerprint())
	if _, err := ag2.Bootstrap(ctx); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("duplicate enroll: %v", err)
	}

	// Deleting the probe revokes its certificate.
	if rec := adminDo(t, mux, "DELETE", "/api/v1/fleet/probes/p1", ""); rec.Code != 204 {
		t.Fatal(rec.Body.String())
	}
	time.Sleep(100 * time.Millisecond)
	m.mu.Lock()
	_, back := m.live["p1"]
	m.mu.Unlock()
	if back {
		t.Fatal("deleted probe still heartbeating")
	}
}

// The PCAP route takes the packets from the probe it is given, and from the
// most recent online one otherwise.
func TestPCAPRouteSelectsProbe(t *testing.T) {
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "omniel_probe_west\nomniel_probe_east\n")
	}))
	defer ch.Close()
	m, agentURL, _ := startManager(t)
	m.fleet.cfg.HTTP = ch.URL
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	nodes := map[string]*fakeNode{}
	for _, name := range []string{"east", "west"} {
		ag, err := newAgent(t, agentURL, name, testToken, m.CAFingerprint())
		if err != nil {
			t.Fatal(err)
		}
		mc, err := ag.Bootstrap(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ag.Applied(mc, nil, nil)
		node := &fakeNode{pcap: []byte("a capture of the " + name + " probe")}
		nodes[name] = node
		wg.Add(1)
		go func() { defer wg.Done(); ag.Run(ctx, node) }()
	}
	eventually(t, "both probes online", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.online(m.live["east"]) && m.online(m.live["west"])
	})
	srv := api.NewServer(api.ServerConfig{PCAP: m})
	get := func(probe string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/flows/pcap?community_id=1:x&probe="+url.QueryEscape(probe), nil))
		return rec
	}
	for probe, want := range map[string]string{"": "west", "west": "west", "east": "east"} {
		if rec := get(probe); rec.Code != http.StatusOK || rec.Body.String() != string(nodes[want].pcap) {
			t.Errorf("probe %q: %d %q, want the packets of %s", probe, rec.Code, rec.Body, want)
		}
	}
	// The chosen probe's error is reported, not another probe's packets.
	nodes["east"].mu.Lock()
	nodes["east"].err = pcapstore.ErrEvicted
	nodes["east"].mu.Unlock()
	if rec := get("east"); rec.Code != http.StatusGone {
		t.Errorf("evicted on east: %d %q", rec.Code, rec.Body)
	}
	if rec := get("north"); rec.Code == http.StatusOK {
		t.Errorf("unknown probe: %d %q", rec.Code, rec.Body)
	}
}

func TestEnrollRejected(t *testing.T) {
	m, url, _ := startManager(t)
	ctx := context.Background()
	if ag, _ := newAgent(t, url, "p1", "wrong-token-wrong-token", m.CAFingerprint()); ag != nil {
		if _, err := ag.Bootstrap(ctx); err == nil || !strings.Contains(err.Error(), "token") {
			t.Errorf("wrong token: %v", err)
		}
	}
	if ag, _ := newAgent(t, url, "p1", testToken, strings.Repeat("00", 32)); ag != nil {
		if _, err := ag.Bootstrap(ctx); err == nil || !strings.Contains(err.Error(), "pinned") {
			t.Errorf("wrong pin: %v", err)
		}
	}
	if _, err := newAgent(t, url, "Bad-Name", testToken, m.CAFingerprint()); err == nil {
		t.Error("invalid name accepted")
	}
}

// A rejected enrollment logs the probe name only when it is a valid one.
func TestEnrollRejectedLogsValidNameOnly(t *testing.T) {
	m, err := New(Config{StateDir: t.TempDir(), EnrollToken: testToken, TLSNames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	for name, want := range map[string]string{
		"p1":                    "name=p1 ",
		"Bad-Name":              "name=(invalid) ",
		strings.Repeat("a", 33): "name=(invalid) ",
	} {
		logs.Reset()
		rec := httptest.NewRecorder()
		body := `{"token":"wrong","name":"` + name + `"}`
		m.AgentHandler().ServeHTTP(rec, httptest.NewRequest("POST", agent.PathEnroll, strings.NewReader(body)))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, rec.Code)
		}
		if got := logs.String(); !strings.Contains(got, want) {
			t.Errorf("%s: logged %q, want %q", name, got, want)
		}
	}
}

func TestEffectiveMerge(t *testing.T) {
	s, _ := loadState("/nonexistent")
	s.put(GlobalScope, "capture:\n  bpf: tcp\n  cores: 4\nlog:\n  level: info\n", "")
	s.put("p1", "capture:\n  cores: 8\n", "")
	s.put(GlobalScope, "capture:\n  bpf: udp\n  cores: 4\n", "")
	mc := s.effective("p1", "db_p1")
	if mc.Version != 4 {
		t.Errorf("version = %d, want 4", mc.Version)
	}
	for _, want := range []string{"bpf: udp", "cores: 8", "database: db_p1"} {
		if !strings.Contains(mc.YAML, want) {
			t.Errorf("effective lacks %q:\n%s", want, mc.YAML)
		}
	}
	if strings.Contains(mc.YAML, "level") {
		t.Errorf("old revision leaked:\n%s", mc.YAML)
	}
}

// A document without content, like the empty initial revision, configures
// nothing in either scope.
func TestEffectiveEmptyDocument(t *testing.T) {
	for _, doc := range []string{"", "null", "~", "---"} {
		for _, scope := range []string{GlobalScope, "p1"} {
			if err := checkDoc(doc); err != nil {
				t.Fatalf("checkDoc(%q) = %v", doc, err)
			}
			s, _ := loadState("/nonexistent")
			s.put(scope, doc, "")
			mc := s.effective("p1", "db_p1")
			if want := "clickhouse:\n    database: db_p1\n"; mc.Version != 2 || mc.YAML != want {
				t.Errorf("%s = %q: version %d\n%s", scope, doc, mc.Version, mc.YAML)
			}
		}
	}
}

// A running probe fetches its configuration again after the manager restarts
// with another probe prefix, and only then.
func TestProbePrefixChangeReachesRunningProbe(t *testing.T) {
	dir := t.TempDir()
	var handler atomic.Value
	start := func(prefix string) *Manager {
		t.Helper()
		m, err := New(Config{StateDir: dir, EnrollToken: testToken, TLSNames: []string{"127.0.0.1"},
			ClickHouse: ClickHouseConfig{ProbePrefix: prefix}})
		if err != nil {
			t.Fatal(err)
		}
		handler.Store(m.AgentHandler())
		return m
	}
	version := func(m *Manager) uint64 {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.st.effective("p1", m.fleet.database("p1")).Version
	}
	m := start("old_")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.Load().(http.Handler).ServeHTTP(w, r)
	}))
	var err error
	if srv.TLS, err = m.AgentTLS(); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ag, err := newAgent(t, srv.URL, "p1", testToken, m.CAFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	mc, err := ag.Bootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ag.Applied(mc, nil, nil)
	if m = start("old_"); version(m) != mc.Version {
		t.Fatalf("restart with the same prefix: version %d, want %d", version(m), mc.Version)
	}

	m = start("new_")
	node := &fakeNode{}
	done := make(chan struct{})
	go func() { ag.Run(ctx, node); close(done) }()
	defer func() { cancel(); <-done }()
	eventually(t, "the new database", func() bool { return strings.Contains(node.lastApplied().YAML, "database: new_p1") })
	want := node.lastApplied().Version
	if want <= mc.Version {
		t.Errorf("version %d did not grow from %d", want, mc.Version)
	}
	if m = start("new_"); version(m) != want {
		t.Errorf("restart with the same prefix: version %d, want %d", version(m), want)
	}
}

// A state file written before the prefix was recorded does not tell which
// one its probes run with.
func TestProbePrefixUnknownInOldState(t *testing.T) {
	s, _ := loadState("/nonexistent")
	s.Probes["p1"] = &probeRecord{Name: "p1"}
	s.setProbePrefix("omniel_probe_")
	if v := s.effective("p1", "db_p1").Version; v != 2 {
		t.Errorf("version = %d, want 2", v)
	}
}

func TestProbeAlertProgress(t *testing.T) {
	m, _, mux := startManager(t)
	cert := issuedCert(t, probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "east", CSR: newCSR(t, "east")}))
	if got, ok := m.ProbeAlertsUntil()["east"]; !ok || !got.IsZero() {
		t.Fatal("missing heartbeat should preserve replay progress")
	}
	beat := func(until *time.Time) {
		t.Helper()
		if rec := probeDo(t, m, cert, agent.PathHeartbeat, agent.Heartbeat{AlertsUntil: until}); rec.Code != 200 {
			t.Fatalf("heartbeat = %d", rec.Code)
		}
	}
	until := time.Now().Add(-time.Hour)
	beat(&until)
	if got := m.ProbeAlertsUntil()["east"]; !got.Equal(until) {
		t.Fatalf("got %v, want %v", got, until)
	}
	if rec := adminDo(t, mux, "GET", "/api/v1/fleet/probes", ""); rec.Code != 200 || strings.Contains(rec.Body.String(), "alerts_until") {
		t.Fatal("unexpected admin heartbeat view")
	}
	beat(&time.Time{})
	if got, ok := m.ProbeAlertsUntil()["east"]; !ok || !got.IsZero() {
		t.Fatal("reader has not caught up")
	}
	beat(nil)
	if _, ok := m.ProbeAlertsUntil()["east"]; ok {
		t.Fatal("heartbeat without reader progress should use normal delivery")
	}
}
