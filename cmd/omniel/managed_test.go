package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/agent"
	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/intel"
	"github.com/yaklang/omniel/internal/manager"
	"github.com/yaklang/omniel/internal/pcapstore"
)

func TestManagedOverlay(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	base.Capture.Cores = 4
	base.Manager.URL = "https://m:8443"

	next, err := overlay(base, agent.ManagedConfig{Version: 2, YAML: "capture:\n  bpf: tcp port 80\n  cores: 8\ndetect:\n  rules: false\nclickhouse:\n  database: omniel_probe_a\n  addr: [ch:9000]\n"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Capture.Interface != "eth1" || next.Capture.BPF != "tcp port 80" || next.ClickHouse.Database != "omniel_probe_a" {
		t.Fatalf("overlay = %+v", next.Capture)
	}
	if base.ClickHouse.Addr[0] != "127.0.0.1:9000" {
		t.Fatal("overlay modified the base config")
	}
	want := []string{"capture.bpf", "capture.cores", "clickhouse.addr", "clickhouse.database", "detect.rules"}
	if got := diff(base, next); !reflect.DeepEqual(got, want) {
		t.Fatalf("diff = %v, want %v", got, want)
	}

	for _, doc := range []string{"manager:\n  url: https://evil:1\n", "capture:\n  nosuch: 1\n", "capture:\n  cores: 0\n", "log: {format: bad}",
		"capture:\n  bpf: udp portt\n", "auth:\n  tls: bogus\n", "auth:\n  session_ttl: 0s\n",
		"api:\n  listen: not-an-address\n", "api:\n  listen: 127.0.0.1:99999\n"} {
		if _, err := overlay(base, agent.ManagedConfig{YAML: doc}); err == nil {
			t.Errorf("overlay accepted %q", doc)
		}
	}
}

func TestManagedInterfaceValidation(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "omniel_base_missing0"

	// Reject a managed change to a nonexistent interface without applying hot keys.
	n := &node{rules: &ruleSwitch{}}
	n.rules.on.Store(true)
	m := &managed{base: base, run: base, n: n}
	if _, err := m.Apply(agent.ManagedConfig{Version: 2, YAML: "detect: {rules: false}\ncapture: {interface: omniel_no_such_iface0}\n"}); err == nil || !strings.Contains(err.Error(), "capture.interface") || !n.rules.on.Load() || !m.run.Detect.Rules {
		t.Fatalf("missing interface: rules=%v/%v err=%v", n.rules.on.Load(), m.run.Detect.Rules, err)
	}

	// Reject a managed change to an interface that exists but is down.
	origLookup := interfaceByName
	interfaceByName = func(name string) (*net.Interface, error) {
		if name == "down0" {
			return &net.Interface{Name: name, Flags: 0}, nil
		}
		return origLookup(name)
	}
	t.Cleanup(func() { interfaceByName = origLookup })
	if _, err := m.Apply(agent.ManagedConfig{Version: 2, YAML: "detect: {rules: false}\ncapture: {interface: down0}\n"}); err == nil || !strings.Contains(err.Error(), "is down") || !n.rules.on.Load() || !m.run.Detect.Rules {
		t.Fatalf("down interface: rules=%v/%v err=%v", n.rules.on.Load(), m.run.Detect.Rules, err)
	}
	interfaceByName = origLookup

	// Unrelated managed changes keep working when capture.interface is unchanged.
	if _, err := m.Apply(agent.ManagedConfig{Version: 3, YAML: "detect: {rules: false}\n"}); err != nil || n.rules.on.Load() {
		t.Fatalf("unchanged interface: rules=%v err=%v", n.rules.on.Load(), err)
	}

	// Changing to an existing up interface succeeds and is reported as pending restart.
	if _, err := net.InterfaceByName("lo"); err == nil {
		m2 := &managed{base: base, run: base}
		pending, err := m2.Apply(agent.ManagedConfig{Version: 4, YAML: "capture: {interface: lo}\n"})
		if err != nil || !reflect.DeepEqual(pending, []string{"capture.interface"}) {
			t.Fatalf("valid interface lo: pending=%v err=%v", pending, err)
		}
	}

	// On restart, a managed config naming a missing interface falls back to the
	// last accepted config rather than booting with the broken interface.
	const token = "0123456789abcdef-token"
	mgrSrv, err := manager.New(manager.Config{StateDir: t.TempDir(), EnrollToken: token, TLSNames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	tc, err := mgrSrv.AgentTLS()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(mgrSrv.AgentHandler())
	srv.TLS = tc
	srv.StartTLS()
	defer srv.Close()
	admin := http.NewServeMux()
	mgrSrv.RegisterAdmin(admin)
	save := func(doc string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"yaml": doc})
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/fleet/config/global", strings.NewReader(string(body))))
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Body)
		}
	}
	restartBase := defaultConfig()
	restartBase.Capture.Interface = "eth1"
	restartBase.Manager = agent.Config{URL: srv.URL, Name: "p1", Token: token, CASHA256: mgrSrv.CAFingerprint(),
		StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond}

	save("capture: {interface: omniel_no_such_iface0}")
	_, cfg, err := joinManager(context.Background(), restartBase)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Capture.Interface != "eth1" || cfg.ClickHouse.Database != "omniel_probe_p1" || !cfg.ClickHouse.KeepTTL {
		t.Fatalf("fallback without prior accepted config = interface %q db %q keepTTL %v", cfg.Capture.Interface, cfg.ClickHouse.Database, cfg.ClickHouse.KeepTTL)
	}

	save("capture: {bpf: tcp}")
	if _, cfg, err = joinManager(context.Background(), restartBase); err != nil {
		t.Fatal(err)
	}
	if cfg.Capture.BPF != "tcp" || cfg.Capture.Interface != "eth1" {
		t.Fatalf("accepted config = bpf %q interface %q", cfg.Capture.BPF, cfg.Capture.Interface)
	}

	save("capture: {interface: omniel_no_such_iface0, bpf: udp}")
	if _, cfg, err = joinManager(context.Background(), restartBase); err != nil {
		t.Fatal(err)
	}
	if cfg.Capture.Interface != "eth1" || cfg.Capture.BPF != "tcp" {
		t.Fatalf("fallback to last accepted config = interface %q bpf %q", cfg.Capture.Interface, cfg.Capture.BPF)
	}
}

func TestManagedIntel(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	path := filepath.Join(t.TempDir(), "feed")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	const remote = "{name: feed, url: https://example.org/feed}"
	for _, source := range []string{
		"{name: feed, url: invalid}",
		"{name: feed, url: https://example.org, format: invalid}",
		"{name: feed, url: https://example.org, type: invalid}",
		remote + ", " + remote,
		fmt.Sprintf("{name: feed, path: %q}", path),
		fmt.Sprintf("{name: feed, path: %q}", path+".missing"),
		fmt.Sprintf("{name: feed, url: https://example.org, ca_file: %q}", path),
		fmt.Sprintf("{name: feed, url: https://example.org, ca_file: %q}", path+".missing"),
	} {
		mc := agent.ManagedConfig{YAML: "detect: {rules: false}\nintel: [" + source + "]"}
		m := &managed{base: base, run: base, n: &node{rules: &ruleSwitch{}}}
		if _, err := m.Apply(mc); err == nil || !strings.Contains(err.Error(), "intel") || !m.run.Detect.Rules {
			t.Errorf("source %s: rules = %v, err = %v", source, m.run.Detect.Rules, err)
		}
	}

	if err := os.WriteFile(path, []byte("domain example.org"), 0600); err != nil {
		t.Fatal(err)
	}
	m := &managed{base: base, run: base}
	doc := fmt.Sprintf("intel: [%s, {name: local, path: %q}]", remote, path)
	pending, err := m.Apply(agent.ManagedConfig{YAML: doc})
	if err != nil || !reflect.DeepEqual(pending, []string{"intel"}) {
		t.Fatalf("pending = %v, err = %v", pending, err)
	}

	// A local source that became unreadable does not block other changes.
	base.Intel = []intel.Source{{Name: "local", Path: path + ".missing"}}
	m = &managed{base: base, run: base, n: &node{rules: &ruleSwitch{}}}
	m.n.rules.on.Store(true)
	if _, err := m.Apply(agent.ManagedConfig{YAML: "detect: {rules: false}"}); err != nil || m.n.rules.on.Load() {
		t.Fatalf("rules = %v, err = %v", m.n.rules.on.Load(), err)
	}
}

func TestListenAddresses(t *testing.T) {
	c := defaultConfig()
	c.Capture.Interface = "eth1"
	for _, addr := range []string{":8080", "0.0.0.0:0", "[::1]:8080", "[fe80::1%eth0]:8080", "localhost:http",
		"probe-1.example.org.:8080", "my_host:8080", "10-0-0-1:8080"} {
		c.API.Listen = addr
		if err := c.validate(); err != nil {
			t.Errorf("%q: %v", addr, err)
		}
	}
	for _, addr := range []string{"*:8080", " 127.0.0.1:8080", "127.0.0.1 :8080", "bad host:8080", "foo/bar:8080", "a\x00b:8080",
		"999.999.999.999:8080", "127.1:8080", "[not-an-ip]:8080", "[::g]:8080", "a..b:8080", ".:8080", "-a:8080", "a-:8080",
		strings.Repeat("a", 64) + ":8080", strings.Repeat("a.", 127) + "a:8080"} {
		if _, err := overlay(c, agent.ManagedConfig{YAML: fmt.Sprintf("api:\n  listen: %q\n", addr)}); err == nil || !strings.Contains(err.Error(), "api.listen") {
			t.Errorf("%q: overlay returned %v", addr, err)
		}
	}
}

func TestDebugListenAddresses(t *testing.T) {
	c := defaultConfig()
	c.Capture.Interface = "eth1"
	for _, addr := range []string{"", "127.0.0.1:6060", "[::1]:6060", "localhost:6060", "localhost:http"} {
		c.API.DebugListen = addr
		if err := c.validate(); err != nil {
			t.Errorf("%q: %v", addr, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:65536", "[::1]:-1", "localhost:no-such-port", "127.0.0.1", "0.0.0.0:6060"} {
		if _, err := overlay(c, agent.ManagedConfig{YAML: fmt.Sprintf("api:\n  debug_listen: %q\n", addr)}); err == nil || !strings.Contains(err.Error(), "api.debug_listen") {
			t.Errorf("%q: overlay returned %v", addr, err)
		}
	}
}

func TestHeartbeatCoreStats(t *testing.T) {
	got := coreStats(capture.CoreStats{Core: 1, Packets: 2, Bytes: 3, Drops: 4, Events: 5, Flows: 6, Active: 7, FeedErrors: 8, SinkErrors: 9})
	want := agent.CoreStats{Core: 1, Packets: 2, Bytes: 3, Drops: 4, Events: 5, Flows: 6, Active: 7, FeedErrors: 8, SinkErrors: 9}
	if got != want {
		t.Fatalf("coreStats = %+v, want %+v", got, want)
	}
}

func TestManagedApplyHotKeys(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	n := &node{rules: &ruleSwitch{}}
	n.rules.on.Store(true)
	m := &managed{base: base, run: base, n: n}

	pending, err := m.Apply(agent.ManagedConfig{Version: 2, YAML: "detect:\n  rules: false\nlog:\n  level: debug\ncapture:\n  cores: 2\n"})
	if err != nil {
		t.Fatal(err)
	}
	if n.rules.on.Load() || logLevel.Level().String() != "DEBUG" {
		t.Error("hot keys not applied")
	}
	if strings.Join(pending, ",") != "capture.cores" {
		t.Errorf("pending = %v", pending)
	}
	// Reverting the restart-only key clears the pending list.
	pending, err = m.Apply(agent.ManagedConfig{Version: 3, YAML: "detect:\n  rules: false\n"})
	if err != nil || len(pending) != 0 || logLevel.Level().String() != "INFO" {
		t.Errorf("pending = %v, %v, level %v", pending, err, logLevel.Level())
	}
}

func TestRejectedConfigKeepsRules(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	n := &node{rules: &ruleSwitch{}}
	n.rules.on.Store(true)
	m := &managed{base: base, run: base, n: n}
	_, err := m.Apply(agent.ManagedConfig{YAML: "detect: {rules: false}\nlog: {level: invalid}\n"})
	if err == nil || !n.rules.on.Load() || !m.run.Detect.Rules {
		t.Fatalf("rules after rejection: %v, %v", n.rules.on.Load(), err)
	}
}

// idleNode only answers heartbeats.
type idleNode struct{}

func (idleNode) Status(context.Context) agent.Heartbeat                       { return agent.Heartbeat{} }
func (idleNode) Apply(agent.ManagedConfig) ([]string, error)                  { return nil, nil }
func (idleNode) ExportPCAP(context.Context, io.Writer, pcapstore.Query) error { return nil }

// A probe that restarts while its managed config is rejected starts with
// the last one it accepted, or at least with its assigned database.
func TestRestartWithRejectedManagedConfig(t *testing.T) {
	const token = "0123456789abcdef-token"
	m, err := manager.New(manager.Config{StateDir: t.TempDir(), EnrollToken: token, TLSNames: []string{"127.0.0.1"}})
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
	defer srv.Close()
	admin := http.NewServeMux()
	m.RegisterAdmin(admin)
	save := func(doc string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"yaml": doc})
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/fleet/config/global", strings.NewReader(string(body))))
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Body)
		}
	}
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	base.Manager = agent.Config{URL: srv.URL, Name: "p1", Token: token, CASHA256: m.CAFingerprint(),
		StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond}
	start := func(bpf string, ttlDays int, keepTTL bool) *managed {
		t.Helper()
		mgr, cfg, err := joinManager(context.Background(), base)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ClickHouse.Database != "omniel_probe_p1" || cfg.Capture.BPF != bpf ||
			cfg.ClickHouse.TTLDays != ttlDays || cfg.ClickHouse.KeepTTL != keepTTL {
			t.Fatalf("started with database %q, bpf %q, ttl_days %d, keep %v", cfg.ClickHouse.Database, cfg.Capture.BPF,
				cfg.ClickHouse.TTLDays, cfg.ClickHouse.KeepTTL)
		}
		if !reflect.DeepEqual(mgr.run, cfg) {
			t.Error("the running config is not the one started with")
		}
		return mgr
	}

	// Nothing accepted before: the retention of existing tables is kept,
	// whether or not the rejected config has a usable one.
	for _, doc := range []string{
		"capture: {cores: 100000}\nclickhouse: {ttl_days: 365}",
		"capture: {cores: 100000}",
		"clickhouse: {ttl_days: -1}",
		"clickhouse: {ttl_days: a year}",
		"clickhouse: {ttl_days: [365]}",
		"clickhouse: {ttl_days: 99999999999999999999}",
	} {
		save(doc) // versions 2 to 7
		start("", 30, true)
	}
	save("capture: {bpf: tcp}\nclickhouse: {ttl_days: 365}") // version 8
	start("tcp", 365, false)
	save("capture: {bpf: udp}\nclickhouse: {ttl_days: -1}") // version 9
	mgr := start("tcp", 365, false)

	// The heartbeat names the version in effect and the rejected one.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { mgr.agent.Run(ctx, idleNode{}); close(done) }()
	stop := func() { cancel(); <-done }
	defer stop()
	var v manager.ProbeView
	for deadline := time.Now().Add(5 * time.Second); v.Heartbeat == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/fleet/probes/p1", nil))
		json.Unmarshal(rec.Body.Bytes(), &v)
	}
	if v.Heartbeat == nil {
		t.Fatal("no heartbeat")
	}
	if c := v.Heartbeat.Config; c.Version != 8 || !strings.HasPrefix(c.Error, "version 9: ") {
		t.Errorf("reported config %+v", c)
	}

	stop()
	save("intel: [{name: feed, url: invalid}]")
	start("tcp", 365, false)

	// Without the manager the outcome is the same.
	srv.Close()
	start("tcp", 365, false)
}

// A probe that kept the retention of existing tables sets it on the next
// start, even if it equals the local ttl_days.
func TestKeptTTLIsPending(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	run := base
	run.ClickHouse.KeepTTL = true
	m := &managed{base: base, run: run}
	for _, doc := range []string{"clickhouse: {ttl_days: 30}", "clickhouse: {ttl_days: 365}", ""} {
		pending, err := m.Apply(agent.ManagedConfig{Version: 2, YAML: doc})
		if err != nil || strings.Join(pending, ",") != "clickhouse.ttl_days" {
			t.Errorf("%q: pending = %v, %v", doc, pending, err)
		}
	}
}

// Opening a node with KeepTTL leaves the TTL of every existing table alone.
// Set OMNIEL_CLICKHOUSE and OMNIEL_CLICKHOUSE_HTTP to run.
func TestOpenKeepsTTL(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	const db = "omniel_test_open_keeps_ttl"
	ctx := context.Background()
	query := func(q string) string {
		t.Helper()
		resp, err := http.Post(endpoint, "text/plain", strings.NewReader(q))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", q, b)
		}
		return strings.TrimSpace(string(b))
	}
	query("DROP DATABASE IF EXISTS " + db)
	t.Cleanup(func() { query("DROP DATABASE IF EXISTS " + db) })
	open := func(ttlDays int, keep bool) {
		t.Helper()
		cfg := defaultConfig()
		cfg.Capture.Interface, cfg.Capture.Cores = "lo", 1
		cfg.PCAP.Dir, cfg.Auth.Dir, cfg.API.Listen = t.TempDir(), t.TempDir(), "127.0.0.1:0"
		cfg.ClickHouse.Addr, cfg.ClickHouse.HTTP, cfg.ClickHouse.Database = []string{native}, endpoint, db
		cfg.ClickHouse.TTLDays, cfg.ClickHouse.KeepTTL = ttlDays, keep
		n := &node{cfg: cfg}
		// Capture opens last and needs CAP_NET_RAW.
		if err := n.open(ctx); err != nil && !errors.Is(err, syscall.EPERM) {
			t.Fatal(err)
		}
		if n.engine != nil {
			done, cancel := context.WithCancel(ctx)
			cancel()
			n.engine.Run(done)
		}
		if err := n.close(); err != nil {
			t.Fatal(err)
		}
	}
	tables := func(ttl string) string {
		return query("SELECT count() FROM system.tables WHERE database = '" + db + "' AND engine_full LIKE '%" + ttl + "%'")
	}
	open(365, false)
	all := tables("toIntervalDay(365)")
	open(30, true)
	if got := tables("toIntervalDay(365)"); all == "0" || got != all {
		t.Errorf("%s of %s tables kept their TTL", got, all)
	}
	open(90, false)
	if got := tables("toIntervalDay(90)"); got != all {
		t.Errorf("the TTL of %s of %s tables follows ttl_days", got, all)
	}
}
