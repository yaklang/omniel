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
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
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

func managedRestart(t *testing.T) (*Config, func(string), func(string, int, bool) *managed, *http.ServeMux, *httptest.Server) {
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
	t.Cleanup(srv.Close)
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

	return &base, save, start, admin, srv
}

func TestLegacyRetention(t *testing.T) {
	base, save, start, _, _ := managedRestart(t)
	base.Capture.Cores = 2
	base.PCAP.Dir, base.PCAP.BlockSize, base.PCAP.MaxSize = t.TempDir(), 1<<20, 2<<20
	base.Files.Dir, base.Files.Store, base.Files.MaxSize = t.TempDir(), true, 16<<20
	save("pcap: {block_size: 2MiB, max_size: 12MiB}\nfiles: {max_size: 64MiB}")
	start("", 30, false)
	// Older probes have only the fetched config, which bootstrap replaces.
	if err := os.Remove(filepath.Join(base.Manager.StateDir, "applied.json")); err != nil {
		t.Fatal(err)
	}
	save("capture: {cores: 0}")
	mgr := start("", 30, true)
	if c := mgr.run; !mgr.localFallback || c.PCAP.BlockSize != 2<<20 || c.PCAP.MaxSize != 12<<20 || c.Files.MaxSize != 64<<20 {
		t.Fatalf("fallback limits: %+v, %s", c.PCAP, c.Files.MaxSize)
	}

	// The download is now the rejected revision. Keep the running limits,
	// allowing for more cores and a larger local file budget.
	mgr.agent.SaveRetention(retention(mgr.run))
	base.Capture.Cores, base.PCAP.MaxSize, base.Files.MaxSize = 8, 8<<20, 80<<20
	c := start("", 30, true).run
	if c.PCAP.BlockSize != 2<<20 || c.PCAP.MaxSize != 16<<20 || c.Files.MaxSize != 80<<20 {
		t.Fatalf("saved limits: %+v, %s", c.PCAP, c.Files.MaxSize)
	}
	base.PCAP.Dir, base.Files.Dir, base.Files.MaxSize = t.TempDir(), t.TempDir(), 16<<20
	c = start("", 30, true).run
	if c.PCAP != base.PCAP || c.Files.MaxSize != base.Files.MaxSize {
		t.Fatalf("new directories: %+v, %s", c.PCAP, c.Files.MaxSize)
	}
}

// A probe that restarts while its managed config is rejected starts with
// the last one it accepted, or at least with its assigned database.
func TestRestartWithRejectedManagedConfig(t *testing.T) {
	_, save, start, admin, srv := managedRestart(t)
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

// setInterfaces makes checkInterface see only the given interfaces, by name
// and whether they are up. The map may change during the test.
func setInterfaces(t *testing.T, up map[string]bool) {
	t.Helper()
	orig := interfaceByName
	t.Cleanup(func() { interfaceByName = orig })
	interfaceByName = func(name string) (*net.Interface, error) {
		isUp, ok := up[name]
		if !ok {
			return nil, errors.New("no such network interface")
		}
		iface := &net.Interface{Name: name}
		if isUp {
			iface.Flags = net.FlagUp
		}
		return iface, nil
	}
}

// A running probe rejects a managed config that changes capture.interface
// to one it cannot capture on, before any hot key applies.
func TestApplyChecksChangedInterface(t *testing.T) {
	up := map[string]bool{"eth2": true, "down0": false}
	setInterfaces(t, up)
	base := defaultConfig()
	base.Capture.Interface = "eth1" // missing: only a change is checked
	rules := &ruleSwitch{}
	rules.on.Store(true)
	m := &managed{base: base, run: base, n: &node{rules: rules}}
	for name, want := range map[string]string{"missing0": "no such network interface", "down0": "is down"} {
		_, err := m.Apply(agent.ManagedConfig{Version: 2, YAML: "detect: {rules: false}\ncapture: {interface: " + name + "}"})
		if err == nil || !strings.Contains(err.Error(), want) || !rules.on.Load() || !m.run.Detect.Rules {
			t.Errorf("%s: rules on %v, err %v", name, rules.on.Load(), err)
		}
	}
	if pending, err := m.Apply(agent.ManagedConfig{Version: 3, YAML: "capture: {interface: eth2}"}); err != nil || strings.Join(pending, ",") != "capture.interface" {
		t.Errorf("usable interface: pending %v, err %v", pending, err)
	}
	if pending, err := m.Apply(agent.ManagedConfig{Version: 4, YAML: "detect: {rules: false}"}); err != nil || len(pending) != 0 || rules.on.Load() {
		t.Errorf("unchanged interface: pending %v, rules on %v, err %v", pending, rules.on.Load(), err)
	}

	// With eth2 accepted and pending a restart, going back to the interface
	// still in use is a change too.
	ag, err := agent.New(agent.Config{URL: "https://127.0.0.1:1", Name: "p1", Token: "0123456789abcdef-token",
		CASHA256: strings.Repeat("0", 64), StateDir: t.TempDir(), Heartbeat: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	m.agent = ag
	ag.Applied(agent.ManagedConfig{Version: 5, YAML: "capture: {interface: eth2}"}, []string{"capture.interface"}, nil)
	if _, err := m.Apply(agent.ManagedConfig{Version: 6}); err == nil || !strings.Contains(err.Error(), "eth1") {
		t.Errorf("back to a missing interface: err %v", err)
	}
	up["eth1"] = true
	if _, err := m.Apply(agent.ManagedConfig{Version: 6}); err != nil {
		t.Errorf("back to a usable interface: %v", err)
	}
}

// Changing capture.interface and capture.bpf together defers the new filter
// until the restart that switches interfaces, while other hot keys still apply.
func TestApplyDefersBPFWhenInterfaceChanges(t *testing.T) {
	setInterfaces(t, map[string]bool{"eth1": true, "eth2": true})
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	base.Capture.BPF = "not udp port 53"
	rules := &ruleSwitch{}
	rules.on.Store(true)
	// A nil engine ensures Apply cannot hot-swap BPF on the running interface.
	m := &managed{base: base, run: base, n: &node{rules: rules}}

	pending, err := m.Apply(agent.ManagedConfig{
		Version: 2,
		YAML:    "capture:\n  interface: eth2\n  bpf: \"\"\ndetect:\n  rules: false\n",
	})
	if err != nil {
		t.Fatalf("Apply clearing BPF on new interface: %v", err)
	}
	if got, want := strings.Join(pending, ","), "capture.bpf,capture.interface"; got != want {
		t.Errorf("pending = %q, want %q", got, want)
	}
	if m.run.Capture.Interface != "eth1" || m.run.Capture.BPF != "not udp port 53" {
		t.Errorf("running capture = (%q, %q), want (eth1, not udp port 53)", m.run.Capture.Interface, m.run.Capture.BPF)
	}
	if rules.on.Load() || m.run.Detect.Rules {
		t.Error("detect.rules did not hot-apply")
	}

	pending, err = m.Apply(agent.ManagedConfig{
		Version: 3,
		YAML:    "capture:\n  interface: eth2\n  bpf: udp port 9999\ndetect:\n  rules: false\n",
	})
	if err != nil {
		t.Fatalf("Apply changing BPF on new interface: %v", err)
	}
	if got, want := strings.Join(pending, ","), "capture.bpf,capture.interface"; got != want {
		t.Errorf("pending = %q, want %q", got, want)
	}
	if m.run.Capture.BPF != "not udp port 53" {
		t.Errorf("running BPF = %q, want not udp port 53", m.run.Capture.BPF)
	}

	// Reverting capture.interface while keeping the original BPF clears pending.
	pending, err = m.Apply(agent.ManagedConfig{
		Version: 4,
		YAML:    "detect:\n  rules: false\n",
	})
	if err != nil || len(pending) != 0 {
		t.Errorf("revert: pending = %v, err = %v", pending, err)
	}
}

var testLinkSeq atomic.Uint32

// newTestWireGuard creates a fresh wireguard interface with a unique name
// without deleting any pre-existing interface, and removes it only if creation
// succeeded.
func newTestWireGuard(t *testing.T, counter *atomic.Uint32) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for wireguard/veth interfaces and AF_PACKET")
	}
	pid := os.Getpid() & 0xffff
	for attempt := 0; attempt < 32; attempt++ {
		seq := counter.Add(1) & 0xff
		wg := fmt.Sprintf("omwg%04x%02x", pid, seq)
		if _, err := net.InterfaceByName(wg); err == nil {
			continue
		}
		if out, err := exec.Command("ip", "link", "add", wg, "type", "wireguard").CombinedOutput(); err != nil {
			if strings.Contains(string(out), "File exists") {
				continue
			}
			t.Skipf("wireguard interface unavailable: %v %s", err, strings.TrimSpace(string(out)))
		}
		t.Cleanup(func() { exec.Command("ip", "link", "del", wg).Run() })
		if out, err := exec.Command("ip", "link", "set", wg, "up").CombinedOutput(); err != nil {
			t.Fatalf("ip link set %s up: %v %s", wg, err, out)
		}
		return wg
	}
	t.Fatal("could not allocate unique wireguard interface name")
	return ""
}

// newTestVeth creates a fresh veth pair with unique names without deleting any
// pre-existing interface, and removes it only if creation succeeded.
func newTestVeth(t *testing.T, counter *atomic.Uint32) (tx, rx string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for wireguard/veth interfaces and AF_PACKET")
	}
	pid := os.Getpid() & 0xffff
	for attempt := 0; attempt < 32; attempt++ {
		seq := counter.Add(1) & 0xff
		a := fmt.Sprintf("om%04x%02xa", pid, seq)
		b := fmt.Sprintf("om%04x%02xb", pid, seq)
		if _, err := net.InterfaceByName(a); err == nil {
			continue
		}
		if _, err := net.InterfaceByName(b); err == nil {
			continue
		}
		if out, err := exec.Command("ip", "link", "add", a, "type", "veth", "peer", "name", b).CombinedOutput(); err != nil {
			if strings.Contains(string(out), "File exists") {
				continue
			}
			t.Fatalf("ip link add %s/%s: %v %s", a, b, err, out)
		}
		t.Cleanup(func() { exec.Command("ip", "link", "del", a).Run() })
		for _, name := range []string{a, b} {
			os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/disable_ipv6", []byte("1"), 0)
			if out, err := exec.Command("ip", "link", "set", name, "up").CombinedOutput(); err != nil {
				t.Fatalf("ip link set %s up: %v %s", name, err, out)
			}
		}
		return a, b
	}
	t.Fatal("could not allocate unique veth names")
	return "", ""
}

func TestManagedTestLinksPreserveExisting(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for dummy/wireguard/veth interfaces")
	}
	pid := os.Getpid() & 0xffff
	addDummy := func(name string) bool {
		if _, err := net.InterfaceByName(name); err == nil {
			return false
		}
		out, err := exec.Command("ip", "link", "add", name, "type", "dummy").CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "File exists") {
				return false
			}
			t.Skipf("dummy interface unavailable: %v %s", err, strings.TrimSpace(string(out)))
		}
		t.Cleanup(func() { exec.Command("ip", "link", "del", name).Run() })
		t.Cleanup(func() {
			if _, err := net.InterfaceByName(name); err != nil {
				t.Errorf("pre-existing interface %s was deleted: %v", name, err)
			}
		})
		return true
	}

	var wgSeq atomic.Uint32
	var existingWG string
	for start := uint32(0x80); start < 0xb0; start++ {
		cand := fmt.Sprintf("omwg%04x%02x", pid, (start+1)&0xff)
		if addDummy(cand) {
			wgSeq.Store(start)
			existingWG = cand
			break
		}
	}
	if existingWG == "" {
		t.Fatal("could not create pre-existing dummy interface for wireguard")
	}

	var vethSeq atomic.Uint32
	var existingTX, existingRX string
	for start := uint32(0xb0); start < 0xf0; start++ {
		candTX := fmt.Sprintf("om%04x%02xa", pid, (start+1)&0xff)
		candRX := fmt.Sprintf("om%04x%02xb", pid, (start+2)&0xff)
		if _, err := net.InterfaceByName(candTX); err == nil {
			continue
		}
		if _, err := net.InterfaceByName(candRX); err == nil {
			continue
		}
		if !addDummy(candTX) {
			continue
		}
		if !addDummy(candRX) {
			continue
		}
		vethSeq.Store(start)
		existingTX, existingRX = candTX, candRX
		break
	}
	if existingTX == "" || existingRX == "" {
		t.Fatal("could not create pre-existing dummy interfaces for veth")
	}

	tx, rx := newTestVeth(t, &vethSeq)
	if tx == existingTX || rx == existingRX {
		t.Fatalf("reused pre-existing veth interface (%s, %s)", tx, rx)
	}
	wg := newTestWireGuard(t, &wgSeq)
	if wg == existingWG {
		t.Fatalf("reused pre-existing wireguard interface %s", wg)
	}
}

// Switching from a raw (ARPHRD_NONE) interface to an Ethernet interface with a
// VLAN filter must succeed and defer capture.bpf until restart; returning to
// the running interface resumes hot-reloading capture.bpf.
func TestApplyDefersBPFOnLiveInterfaceSwitch(t *testing.T) {
	wg := newTestWireGuard(t, &testLinkSeq)
	_, rx := newTestVeth(t, &testLinkSeq)

	eng, err := capture.Open(capture.Config{Interface: wg, Cores: 1, FanoutID: 28645, BPF: "not udp port 53"})
	if err != nil {
		t.Fatalf("capture.Open(%s): %v", wg, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	base := defaultConfig()
	base.Capture.Interface = wg
	base.Capture.BPF = "not udp port 53"
	m := &managed{base: base, run: base, n: &node{engine: eng, rules: &ruleSwitch{}}}

	pending, err := m.Apply(agent.ManagedConfig{
		Version: 2,
		YAML:    fmt.Sprintf("capture:\n  interface: %s\n  bpf: vlan 10\n", rx),
	})
	if err != nil {
		t.Fatalf("Apply switching raw->ethernet with VLAN BPF: %v", err)
	}
	if got, want := strings.Join(pending, ","), "capture.bpf,capture.interface"; got != want {
		t.Errorf("pending = %q, want %q", got, want)
	}
	if m.run.Capture.BPF != "not udp port 53" {
		t.Errorf("running BPF = %q, want not udp port 53", m.run.Capture.BPF)
	}

	// Keeping the running interface applies capture.bpf live.
	pending, err = m.Apply(agent.ManagedConfig{
		Version: 3,
		YAML:    fmt.Sprintf("capture:\n  interface: %s\n  bpf: udp port 53\n", wg),
	})
	if err != nil {
		t.Fatalf("Apply updating BPF on running interface: %v", err)
	}
	if len(pending) != 0 {
		t.Errorf("pending = %v, want empty", pending)
	}
	if m.run.Capture.BPF != "udp port 53" {
		t.Errorf("running BPF = %q, want udp port 53", m.run.Capture.BPF)
	}
}

// A starting probe does not accept a managed config that changes
// capture.interface to one it cannot capture on.
func TestRestartChecksChangedInterface(t *testing.T) {
	up := map[string]bool{"eth2": true, "down0": false}
	setInterfaces(t, up)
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
	base := defaultConfig()
	base.Capture.Interface = "eth1" // missing: only a change is checked
	base.Manager = agent.Config{URL: srv.URL, Name: "p1", Token: token, CASHA256: m.CAFingerprint(),
		StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond}
	start := func(doc, iface, bpf, accepted string, keepTTL bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"yaml": doc})
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/fleet/config/global", strings.NewReader(string(body))))
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Body)
		}
		for range 2 { // the outcome of a restart is the same
			mgr, cfg, err := joinManager(context.Background(), base)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Capture.Interface != iface || cfg.Capture.BPF != bpf || cfg.ClickHouse.KeepTTL != keepTTL ||
				cfg.ClickHouse.Database != "omniel_probe_p1" {
				t.Fatalf("%q: started with interface %q, bpf %q, keep TTL %v, database %q", doc, cfg.Capture.Interface,
					cfg.Capture.BPF, cfg.ClickHouse.KeepTTL, cfg.ClickHouse.Database)
			}
			if last := mgr.agent.LastApplied(); !strings.Contains(last.YAML, accepted) || accepted == "" && last.Version != 0 {
				t.Fatalf("%q: last accepted config %+v", doc, last)
			}
		}
	}

	// Nothing accepted before: start with the local config.
	start("capture: {interface: missing0, bpf: udp}", "eth1", "", "", true)
	start("capture: {interface: down0, bpf: udp}", "eth1", "", "", true)
	// The local interface is not checked, a usable new one is accepted.
	start("capture: {bpf: tcp}", "eth1", "tcp", "bpf: tcp", false)
	start("capture: {interface: eth2, bpf: tcp}", "eth2", "tcp", "interface: eth2", false)
	// Later ones fall back to the last accepted config, also when the
	// managed interface is removed and the local one is missing.
	start("capture: {interface: missing0, bpf: udp}", "eth2", "tcp", "interface: eth2", false)
	start("capture: {interface: down0, bpf: udp}", "eth2", "tcp", "interface: eth2", false)
	start("capture: {bpf: udp}", "eth2", "tcp", "interface: eth2", false)
	// An accepted interface that went down does not block other changes, and
	// is not replaced by the local one when another config is rejected.
	up["eth2"] = false
	start("capture: {interface: eth2, bpf: icmp}", "eth2", "icmp", "bpf: icmp", false)
	start("capture: {interface: missing0}", "eth2", "icmp", "bpf: icmp", false)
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
