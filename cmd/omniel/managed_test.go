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
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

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

	// When the local base interface is unusable and the probe runs on a
	// managed valid interface (lo), reverting the override or explicitly
	// setting the unusable local interface must be rejected both online and
	// on restart, keeping lo while still allowing unrelated hot updates.
	if _, err := net.InterfaceByName("lo"); err == nil {
		revertBase := defaultConfig()
		revertBase.Capture.Interface = "omniel_base_missing0"
		revertBase.Manager = agent.Config{URL: srv.URL, Name: "p2", Token: token, CASHA256: mgrSrv.CAFingerprint(),
			StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond}

		save("capture: {interface: lo}")
		mgr, cfg, err := joinManager(context.Background(), revertBase)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Capture.Interface != "lo" {
			t.Fatalf("boot with managed lo: interface = %q, want lo", cfg.Capture.Interface)
		}
		mgr.n = &node{rules: &ruleSwitch{}}
		mgr.n.rules.on.Store(true)

		// Online revert (omitting capture.interface) must be rejected.
		if _, err := mgr.Apply(agent.ManagedConfig{Version: 10, YAML: "detect: {rules: false}\n"}); err == nil || !strings.Contains(err.Error(), "capture.interface") || !mgr.n.rules.on.Load() || !mgr.run.Detect.Rules {
			t.Fatalf("online revert to missing local interface: rules=%v/%v err=%v", mgr.n.rules.on.Load(), mgr.run.Detect.Rules, err)
		}
		// Online explicit write-back of the missing local interface must be rejected.
		if _, err := mgr.Apply(agent.ManagedConfig{Version: 11, YAML: "detect: {rules: false}\ncapture: {interface: omniel_base_missing0}\n"}); err == nil || !strings.Contains(err.Error(), "capture.interface") || !mgr.n.rules.on.Load() || !mgr.run.Detect.Rules {
			t.Fatalf("online write-back of missing local interface: rules=%v/%v err=%v", mgr.n.rules.on.Load(), mgr.run.Detect.Rules, err)
		}
		// Unrelated hot update that keeps the running interface must still apply.
		if pending, err := mgr.Apply(agent.ManagedConfig{Version: 12, YAML: "capture: {interface: lo}\ndetect: {rules: false}\nclickhouse: {database: omniel_probe_p2}\n"}); err != nil || len(pending) != 0 || mgr.n.rules.on.Load() {
			t.Fatalf("hot update keeping lo: pending=%v rules=%v err=%v", pending, mgr.n.rules.on.Load(), err)
		}

		// Restart after manager reverts capture.interface must fall back to lo
		// without overwriting the previously accepted config.
		save("detect: {rules: false}")
		if _, cfg, err = joinManager(context.Background(), revertBase); err != nil {
			t.Fatal(err)
		}
		if cfg.Capture.Interface != "lo" {
			t.Fatalf("restart after revert: interface = %q, want lo", cfg.Capture.Interface)
		}
		if err := checkInterface(cfg.Capture.Interface); err != nil {
			t.Fatalf("restart fallback interface unusable: %v", err)
		}

		// Restart after manager explicitly writes back the missing local interface must fall back to lo.
		save("capture: {interface: omniel_base_missing0}")
		var mgrAfterExplicit *managed
		if mgrAfterExplicit, cfg, err = joinManager(context.Background(), revertBase); err != nil {
			t.Fatal(err)
		}
		if cfg.Capture.Interface != "lo" {
			t.Fatalf("restart after explicit missing local interface: interface = %q, want lo", cfg.Capture.Interface)
		}
		if last := mgrAfterExplicit.agent.LastApplied(); !strings.Contains(last.YAML, "interface: lo") {
			t.Fatalf("last accepted config overwritten after rejected restart: %+v", last)
		}

		// Same protection when the local interface exists but is down.
		downBase := defaultConfig()
		downBase.Capture.Interface = "down0"
		downBase.Manager = agent.Config{URL: srv.URL, Name: "p3", Token: token, CASHA256: mgrSrv.CAFingerprint(),
			StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond}
		interfaceByName = func(name string) (*net.Interface, error) {
			if name == "down0" {
				return &net.Interface{Name: name, Flags: 0}, nil
			}
			return origLookup(name)
		}
		save("capture: {interface: lo}")
		downMgr, downCfg, err := joinManager(context.Background(), downBase)
		if err != nil {
			t.Fatal(err)
		}
		if downCfg.Capture.Interface != "lo" {
			t.Fatalf("boot with managed lo over down local iface: got %q", downCfg.Capture.Interface)
		}
		downMgr.n = &node{rules: &ruleSwitch{}}
		downMgr.n.rules.on.Store(true)
		if _, err := downMgr.Apply(agent.ManagedConfig{Version: 20, YAML: "detect: {rules: false}\n"}); err == nil || !strings.Contains(err.Error(), "is down") || !downMgr.n.rules.on.Load() {
			t.Fatalf("online revert to down local interface: rules=%v err=%v", downMgr.n.rules.on.Load(), err)
		}
		save("")
		if _, downCfg, err = joinManager(context.Background(), downBase); err != nil {
			t.Fatal(err)
		}
		if downCfg.Capture.Interface != "lo" {
			t.Fatalf("restart after revert to down local interface: interface = %q, want lo", downCfg.Capture.Interface)
		}
		interfaceByName = origLookup

		// Before restart, if a valid managed interface (lo) was already accepted
		// while the probe still runs on a local interface that later disappears,
		// reverting back to the missing local interface must also be rejected.
		pendingBase := defaultConfig()
		pendingBase.Capture.Interface = "omniel_base_missing0"
		pendingBase.Manager = agent.Config{URL: srv.URL, Name: "p4", Token: token, CASHA256: mgrSrv.CAFingerprint(),
			StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond}
		save("capture: {interface: lo}")
		ag4, err := agent.New(pendingBase.Manager)
		if err != nil {
			t.Fatal(err)
		}
		mcLo, err := ag4.Bootstrap(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ag4.Applied(mcLo, []string{"capture.interface"}, nil)
		pendingMgr := &managed{agent: ag4, base: pendingBase, run: pendingBase, n: &node{rules: &ruleSwitch{}}}
		pendingMgr.n.rules.on.Store(true)
		if _, err := pendingMgr.Apply(agent.ManagedConfig{Version: mcLo.Version + 1, YAML: "detect: {rules: false}\n"}); err == nil || !strings.Contains(err.Error(), "capture.interface") || !pendingMgr.n.rules.on.Load() {
			t.Fatalf("revert while lo pending restart: rules=%v err=%v", pendingMgr.n.rules.on.Load(), err)
		}
	}
}

type managedHeartbeatNode struct {
	m *managed
}

func (n managedHeartbeatNode) Status(context.Context) agent.Heartbeat {
	return agent.Heartbeat{Interface: n.m.run.Capture.Interface}
}

func (n managedHeartbeatNode) Apply(mc agent.ManagedConfig) ([]string, error) {
	return n.m.Apply(mc)
}

func (n managedHeartbeatNode) ExportPCAP(context.Context, io.Writer, pcapstore.Query) error {
	return nil
}

func TestManagedPendingInterfaceFallbackOnRestart(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("loopback interface lo unavailable")
	}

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
	probeView := func(name string) manager.ProbeView {
		var v manager.ProbeView
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/fleet/probes/"+name, nil))
		json.Unmarshal(rec.Body.Bytes(), &v)
		return v
	}

	origLookup := interfaceByName
	t.Cleanup(func() { interfaceByName = origLookup })

	// Create a file path to stop node.open right after checkInterface succeeds.
	pcapBlocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(pcapBlocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: local base interface is missing, probe starts on managed lo,
	// accepts a pending-restart switch to nic1 while nic1 is up, then nic1
	// goes down before restart. Two consecutive restarts must keep lo.
	var nic1Up atomic.Bool
	nic1Up.Store(true)
	interfaceByName = func(name string) (*net.Interface, error) {
		if name == "nic1" {
			flags := net.Flags(0)
			if nic1Up.Load() {
				flags = net.FlagUp
			}
			return &net.Interface{Name: name, Flags: flags}, nil
		}
		return origLookup(name)
	}

	base := defaultConfig()
	base.Capture.Interface = "omniel_base_missing0"
	base.PCAP.Dir = pcapBlocker
	base.Manager = agent.Config{URL: srv.URL, Name: "p_pending", Token: token, CASHA256: mgrSrv.CAFingerprint(),
		StateDir: t.TempDir(), Heartbeat: 15 * time.Millisecond}

	save("capture: {interface: lo}")
	mgr, cfg, err := joinManager(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Capture.Interface != "lo" {
		t.Fatalf("initial boot interface = %q, want lo", cfg.Capture.Interface)
	}
	mgr.opened()
	mgr.n = &node{rules: &ruleSwitch{}}
	mgr.n.rules.on.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgr.agent.Run(ctx, managedHeartbeatNode{m: mgr})
		close(done)
	}()
	save("capture: {interface: nic1}")
	var got manager.ProbeView
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		v := probeView("p_pending")
		if v.Heartbeat != nil && reflect.DeepEqual(v.Heartbeat.Config.PendingRestart, []string{"capture.interface"}) {
			got = v
			break
		}
	}
	cancel()
	<-done
	if got.Heartbeat == nil || got.Heartbeat.Interface != "lo" {
		t.Fatalf("pending restart heartbeat = %+v, want interface lo with pending capture.interface", got.Heartbeat)
	}

	nic1Up.Store(false)
	var lastRestartMgr *managed
	for attempt := 1; attempt <= 2; attempt++ {
		rmgr, restartCfg, err := joinManager(context.Background(), base)
		if err != nil {
			t.Fatalf("restart %d: joinManager: %v", attempt, err)
		}
		if restartCfg.Capture.Interface != "lo" {
			t.Fatalf("restart %d: interface = %q, want lo", attempt, restartCfg.Capture.Interface)
		}
		n := &node{cfg: restartCfg}
		openErr := n.open(context.Background())
		if openErr == nil || !strings.Contains(openErr.Error(), "pcap.dir") {
			t.Fatalf("restart %d: expected node.open to pass checkInterface and stop at pcap.dir, got %v", attempt, openErr)
		}
		lastRestartMgr = rmgr
	}

	// Confirm heartbeat after restart reports the fallback lo version and the
	// rejected nic1 version error.
	rctx, rcancel := context.WithCancel(context.Background())
	rdone := make(chan struct{})
	go func() {
		lastRestartMgr.agent.Run(rctx, managedHeartbeatNode{m: lastRestartMgr})
		close(rdone)
	}()
	var postRestart manager.ProbeView
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		v := probeView("p_pending")
		if v.Heartbeat != nil && strings.Contains(v.Heartbeat.Config.Error, "is down") {
			postRestart = v
			break
		}
	}
	rcancel()
	<-rdone
	if postRestart.Heartbeat == nil || postRestart.Heartbeat.Interface != "lo" || postRestart.Heartbeat.Config.Version != 2 {
		t.Fatalf("post-restart heartbeat = %+v, want interface lo and version 2", postRestart.Heartbeat)
	}

	// Case 2: local base interface is down0, which flickers up while a revert
	// is accepted as pending_restart and goes back down before restart.
	var down0Up atomic.Bool
	interfaceByName = func(name string) (*net.Interface, error) {
		if name == "down0" {
			flags := net.Flags(0)
			if down0Up.Load() {
				flags = net.FlagUp
			}
			return &net.Interface{Name: name, Flags: flags}, nil
		}
		return origLookup(name)
	}
	flickerBase := defaultConfig()
	flickerBase.Capture.Interface = "down0"
	flickerBase.PCAP.Dir = pcapBlocker
	flickerBase.Manager = agent.Config{URL: srv.URL, Name: "p_flicker", Token: token, CASHA256: mgrSrv.CAFingerprint(),
		StateDir: t.TempDir(), Heartbeat: 15 * time.Millisecond}

	save("capture: {interface: lo}")
	fmgr, fcfg, err := joinManager(context.Background(), flickerBase)
	if err != nil {
		t.Fatal(err)
	}
	if fcfg.Capture.Interface != "lo" {
		t.Fatalf("flicker initial boot interface = %q, want lo", fcfg.Capture.Interface)
	}
	fmgr.opened()
	fmgr.n = &node{rules: &ruleSwitch{}}
	fmgr.n.rules.on.Store(true)

	down0Up.Store(true)
	fctx, fcancel := context.WithCancel(context.Background())
	fdone := make(chan struct{})
	go func() {
		fmgr.agent.Run(fctx, managedHeartbeatNode{m: fmgr})
		close(fdone)
	}()
	save("detect: {rules: false}")
	var fgot manager.ProbeView
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		v := probeView("p_flicker")
		if v.Heartbeat != nil && reflect.DeepEqual(v.Heartbeat.Config.PendingRestart, []string{"capture.interface"}) {
			fgot = v
			break
		}
	}
	fcancel()
	<-fdone
	if fgot.Heartbeat == nil || fgot.Heartbeat.Interface != "lo" {
		t.Fatalf("flicker pending heartbeat = %+v, want interface lo with pending capture.interface", fgot.Heartbeat)
	}

	down0Up.Store(false)
	for attempt := 1; attempt <= 2; attempt++ {
		_, restartCfg, err := joinManager(context.Background(), flickerBase)
		if err != nil {
			t.Fatalf("flicker restart %d: joinManager: %v", attempt, err)
		}
		if restartCfg.Capture.Interface != "lo" {
			t.Fatalf("flicker restart %d: interface = %q, want lo", attempt, restartCfg.Capture.Interface)
		}
	}

	// Case 3: interface goes down between joinManager and node.open;
	// rollbackStart restores the last started config (lo) and subsequent
	// restarts keep falling back to lo.
	nic1Up.Store(true)
	interfaceByName = func(name string) (*net.Interface, error) {
		if name == "nic1" {
			flags := net.Flags(0)
			if nic1Up.Load() {
				flags = net.FlagUp
			}
			return &net.Interface{Name: name, Flags: flags}, nil
		}
		return origLookup(name)
	}
	toctouBase := defaultConfig()
	toctouBase.Capture.Interface = "omniel_base_missing0"
	toctouBase.PCAP.Dir = pcapBlocker
	toctouBase.Manager = agent.Config{URL: srv.URL, Name: "p_toctou", Token: token, CASHA256: mgrSrv.CAFingerprint(),
		StateDir: t.TempDir(), Heartbeat: 15 * time.Millisecond}

	save("capture: {interface: lo}")
	if _, cfg, err := joinManager(context.Background(), toctouBase); err != nil || cfg.Capture.Interface != "lo" {
		t.Fatalf("toctou initial boot: iface=%q err=%v", cfg.Capture.Interface, err)
	}
	save("capture: {interface: nic1}")
	tmgr, tcfg, err := joinManager(context.Background(), toctouBase)
	if err != nil || tcfg.Capture.Interface != "nic1" {
		t.Fatalf("toctou boot with nic1 up: iface=%q err=%v", tcfg.Capture.Interface, err)
	}
	nic1Up.Store(false)
	openErr := (&node{cfg: tcfg, mgr: tmgr}).open(context.Background())
	if openErr == nil || !strings.Contains(openErr.Error(), "is down") {
		t.Fatalf("toctou node.open: got %v, want down error", openErr)
	}
	fbCfg, ok := tmgr.rollbackStart(openErr)
	if !ok || fbCfg.Capture.Interface != "lo" {
		t.Fatalf("toctou rollbackStart: ok=%v iface=%q", ok, fbCfg.Capture.Interface)
	}
	if err := (&node{cfg: fbCfg, mgr: tmgr}).open(context.Background()); err == nil || !strings.Contains(err.Error(), "pcap.dir") {
		t.Fatalf("toctou fallback node.open: got %v, want pcap.dir after checkInterface", err)
	}
	if _, nextCfg, err := joinManager(context.Background(), toctouBase); err != nil || nextCfg.Capture.Interface != "lo" {
		t.Fatalf("toctou subsequent restart: iface=%q err=%v", nextCfg.Capture.Interface, err)
	}
}

// The cached configs survive any startup in which nothing opened, and every
// earlier one is tried before the probe gives up.
func TestManagedStartKeepsWorkingConfig(t *testing.T) {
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

	up := map[string]bool{}
	origLookup := interfaceByName
	t.Cleanup(func() { interfaceByName = origLookup })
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
	ctx := context.Background()
	open := func(n *node, _ context.Context) error {
		if err := checkInterface(n.cfg.Capture.Interface); err != nil {
			return &captureStartError{err}
		}
		return nil
	}

	type probe struct {
		base  *Config
		save  func(iface string)
		doc   func(yaml string)
		join  func() (*managed, Config)
		start func(want string, open func(*node, context.Context) error) *managed
	}
	setup := func(t *testing.T, name string) probe {
		clear(up)
		up["nic0"], up["nic1"], up["nic2"] = true, true, true
		base := defaultConfig()
		base.Capture.Interface = "missing0"
		base.Manager = agent.Config{URL: srv.URL, Name: name, Token: token, CASHA256: m.CAFingerprint(), StateDir: t.TempDir()}
		p := probe{base: &base}
		p.save = func(iface string) { t.Helper(); p.doc("capture: {interface: " + iface + "}") }
		p.doc = func(yaml string) {
			t.Helper()
			body, _ := json.Marshal(map[string]string{"yaml": yaml})
			rec := httptest.NewRecorder()
			admin.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/fleet/config/global", strings.NewReader(string(body))))
			if rec.Code != http.StatusOK {
				t.Fatal(rec.Body)
			}
		}
		p.join = func() (*managed, Config) {
			t.Helper()
			mgr, cfg, err := joinManager(ctx, base)
			if err != nil {
				t.Fatal(err)
			}
			return mgr, cfg
		}
		p.start = func(want string, open func(*node, context.Context) error) *managed {
			t.Helper()
			mgr, cfg := p.join()
			n, err := openNode(ctx, mgr, cfg, open)
			if want == "" {
				if err == nil {
					t.Fatalf("opened with %q, want an error", n.cfg.Capture.Interface)
				}
				return mgr
			}
			if err != nil || n.cfg.Capture.Interface != want || mgr.run.Capture.Interface != want {
				t.Fatalf("start: err = %v, running %q, want %q", err, mgr.run.Capture.Interface, want)
			}
			return mgr
		}
		return p
	}
	// accept hands the running probe the saved config, as a heartbeat does.
	accept := func(t *testing.T, mgr *managed) {
		t.Helper()
		mc, err := mgr.agent.Bootstrap(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pending, err := mgr.Apply(mc)
		if err != nil || !reflect.DeepEqual(pending, []string{"capture.interface"}) {
			t.Fatalf("apply: pending = %v, err = %v", pending, err)
		}
		mgr.agent.Applied(mc, pending, nil)
	}

	t.Run("same version fails for another reason", func(t *testing.T) {
		p := setup(t, "k1")
		p.save("nic0")
		started := p.start("nic0", open).agent.LastStarted()
		mgr := p.start("", func(*node, context.Context) error { return errors.New("pcap.dir: not writable") })
		if a, s := mgr.agent.LastApplied(), mgr.agent.LastStarted(); a != started || s != started {
			t.Fatalf("cached after the failed start: applied %+v, started %+v, want %+v", a, s, started)
		}
		p.save("missing1")
		p.start("nic0", open)
	})

	t.Run("pending fallback goes down before open", func(t *testing.T) {
		p := setup(t, "k2")
		p.save("nic0")
		mgr := p.start("nic0", open)
		started := mgr.agent.LastStarted()
		p.save("nic1")
		accept(t, mgr)
		p.save("missing1")

		mgr, cfg := p.join()
		if cfg.Capture.Interface != "nic1" || mgr.agent.LastStarted() != started {
			t.Fatalf("joined with %q, last started %+v", cfg.Capture.Interface, mgr.agent.LastStarted())
		}
		up["nic1"] = false
		if n, err := openNode(ctx, mgr, cfg, open); err != nil || n.cfg.Capture.Interface != "nic0" {
			t.Fatalf("fallback did not reach nic0: %v", err)
		}
		p.start("nic0", open)
		p.start("nic0", open)
	})

	t.Run("latest and pending both fail to open", func(t *testing.T) {
		p := setup(t, "k3")
		p.save("nic0")
		mgr := p.start("nic0", open)
		p.save("nic1")
		accept(t, mgr)
		p.save("nic2")
		var tried []string
		mgr = p.start("nic0", func(n *node, _ context.Context) error {
			tried = append(tried, n.cfg.Capture.Interface)
			if n.cfg.Capture.Interface != "nic0" {
				return &captureStartError{errors.New("capture failed")}
			}
			return nil
		})
		if want := []string{"nic2", "nic1", "nic0"}; !reflect.DeepEqual(tried, want) {
			t.Fatalf("tried %v, want %v", tried, want)
		}
		if mgr.latestErr == nil || !strings.Contains(mgr.latestErr.Error(), "capture failed") {
			t.Fatalf("latest error = %v", mgr.latestErr)
		}
	})

	t.Run("cache of a release without started.json", func(t *testing.T) {
		p := setup(t, "k4")
		p.save("nic0")
		mgr := p.start("nic0", open)
		if err := os.Remove(filepath.Join(mgr.base.Manager.StateDir, "started.json")); err != nil {
			t.Fatal(err)
		}
		p.save("nic1")
		p.start("", func(*node, context.Context) error { return errors.New("pcap.dir: not writable") })
		up["nic1"] = false
		p.start("nic0", open)
	})

	t.Run("pending config survives a failed start of a newer one", func(t *testing.T) {
		p := setup(t, "k6")
		p.save("nic0")
		mgr := p.start("nic0", open)
		p.save("nic1")
		accept(t, mgr)
		pending := mgr.agent.LastApplied()
		p.save("nic2")
		up["nic0"] = false
		calls := 0
		mgr = p.start("", func(*node, context.Context) error { calls++; return errors.New("pcap.dir: not writable") })
		if calls != 1 || mgr.agent.LastApplied() != pending {
			t.Fatalf("opened %d times, last applied %+v, want %+v", calls, mgr.agent.LastApplied(), pending)
		}
		up["nic2"] = false
		p.start("nic1", open)
		p.start("nic1", open)
	})

	// The local limits are smaller than the managed ones the data was kept
	// with. Neither a start that fails nor the local fallback may apply them.
	t.Run("stored packets and files outlive a failed start", func(t *testing.T) {
		p := setup(t, "k7")
		up["local0"] = true
		p.base.Capture.Interface, p.base.Capture.Cores = "local0", 1
		p.base.PCAP.Dir, p.base.PCAP.BlockSize, p.base.PCAP.MaxSize = t.TempDir(), 1<<20, 1<<20
		p.base.Files.Dir, p.base.Files.MaxSize, p.base.Files.MaxFileSize = t.TempDir(), 1<<20, 1<<20
		p.base.ClickHouse.Addr = []string{"127.0.0.1"} // no port: fails at once
		p.doc("capture: {interface: nic0}\npcap: {max_size: 4MiB}\nfiles: {max_size: 8MiB}")
		p.start("nic0", open)

		for i := range 3 {
			s, err := pcapstore.Open(pcapstore.Config{Dir: p.base.PCAP.Dir, Cores: 1, BlockDuration: time.Minute, BlockBytes: 1 << 20, MaxBytes: 4 << 20})
			if err != nil {
				t.Fatal(err)
			}
			ci := gopacket.CaptureInfo{Timestamp: time.Unix(int64(1000+i*60), 0), CaptureLength: 60, Length: 60}
			if err := errors.Join(s.WritePacket(0, ci, layers.LinkTypeEthernet, make([]byte, 60)), s.Close()); err != nil {
				t.Fatal(err)
			}
		}
		for _, nic0 := range []bool{true, false} {
			up["nic0"] = nic0
			if err := run(ctx, *p.base); err == nil || !strings.Contains(err.Error(), "clickhouse.addr") {
				t.Fatalf("nic0 up %v: err = %v, want a ClickHouse failure", nic0, err)
			}
			if kept, _ := filepath.Glob(filepath.Join(p.base.PCAP.Dir, "*.pcap")); len(kept) != 3 {
				t.Fatalf("nic0 up %v: %d of 3 blocks left", nic0, len(kept))
			}
		}
		mgr := p.start("local0", open)
		if c := mgr.run; c.PCAP.MaxSize != 4<<20 || c.Files.MaxSize != 8<<20 {
			t.Fatalf("local fallback limits: pcap %v, files %v", c.PCAP.MaxSize, c.Files.MaxSize)
		}
	})

	// Whatever is known about the limits the data was stored under, a start
	// that fails or falls back to the local config removes none of it.
	for _, tc := range []struct {
		name       string
		slash      bool   // the managed directories are spelled differently
		pending    string // accepted for the next restart
		legacy     bool   // no started.json
		local      ByteSize
		wantPCAP   ByteSize
		wantBlocks int // after the start with the local config and one more packet
	}{
		{name: "directory with a trailing slash", slash: true, local: 1 << 20, wantPCAP: 4 << 20, wantBlocks: 4},
		{name: "pending smaller limits in a legacy cache", pending: "1MiB", legacy: true, local: 4 << 20, wantPCAP: 4 << 20, wantBlocks: 4},
		{name: "pending smaller limits", pending: "1MiB", local: 1 << 20, wantPCAP: 4 << 20, wantBlocks: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := setup(t, "k8"+strconv.Itoa(len(tc.name)))
			up["local0"] = true
			p.base.Capture.Interface, p.base.Capture.Cores = "local0", 1
			p.base.PCAP.Dir, p.base.PCAP.BlockSize, p.base.PCAP.MaxSize = t.TempDir(), 1<<20, tc.local
			p.base.ClickHouse.Addr = []string{"127.0.0.1"} // no port: fails at once
			doc := func(iface, size string) string {
				dir := p.base.PCAP.Dir
				if tc.slash {
					dir += "/"
				}
				return "capture: {interface: " + iface + "}\npcap: {dir: " + dir + ", max_size: " + size + "}"
			}
			p.doc(doc("nic0", "4MiB"))
			mgr := p.start("nic0", open)
			if tc.pending != "" {
				p.doc(doc("nic1", tc.pending))
				mc, err := mgr.agent.Bootstrap(ctx)
				if err != nil {
					t.Fatal(err)
				}
				mgr.agent.Applied(mc, []string{"capture.interface", "pcap.max_size"}, nil)
			}
			if tc.legacy {
				if err := os.Remove(filepath.Join(p.base.Manager.StateDir, "started.json")); err != nil {
					t.Fatal(err)
				}
			}
			write := func(s *pcapstore.Store, ts int64) {
				t.Helper()
				ci := gopacket.CaptureInfo{Timestamp: time.Unix(ts, 0), CaptureLength: 60, Length: 60}
				if err := s.WritePacket(0, ci, layers.LinkTypeEthernet, make([]byte, 60)); err != nil {
					t.Fatal(err)
				}
			}
			blocks := func() int {
				kept, _ := filepath.Glob(filepath.Join(p.base.PCAP.Dir, "*.pcap"))
				return len(kept)
			}
			s, err := pcapstore.Open(pcapstore.Config{Dir: p.base.PCAP.Dir, Cores: 1, BlockDuration: time.Minute, BlockBytes: 1 << 20, MaxBytes: 4 << 20})
			if err != nil {
				t.Fatal(err)
			}
			for i := range int64(3) {
				write(s, 1000+i*60)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			for _, managedUp := range []bool{true, false} {
				up["nic0"], up["nic1"] = managedUp, managedUp
				if err := run(ctx, *p.base); err == nil || !strings.Contains(err.Error(), "clickhouse.addr") {
					t.Fatalf("managed interface up %v: err = %v, want a ClickHouse failure", managedUp, err)
				}
				if n := blocks(); n != 3 {
					t.Fatalf("managed interface up %v: %d of 3 blocks left", managedUp, n)
				}
			}

			mgr = p.start("local0", open)
			c := mgr.run
			if c.PCAP.MaxSize != tc.wantPCAP || c.PCAP.BlockSize != 1<<20 || !c.KeepStored {
				t.Fatalf("local fallback: %+v, keep %v", c.PCAP, c.KeepStored)
			}
			n := &node{cfg: c, mgr: mgr}
			if err := n.open(ctx); err == nil || !strings.Contains(err.Error(), "clickhouse.addr") {
				t.Fatal(err)
			}
			n.trimStored(ctx)
			write(n.pcaps, 2000)
			if err := n.close(); err != nil {
				t.Fatal(err)
			}
			if got := blocks(); got != tc.wantBlocks {
				t.Fatalf("%d blocks after the start, want %d", got, tc.wantBlocks)
			}
		})
	}

	t.Run("accepted smaller limits apply once started", func(t *testing.T) {
		dir := t.TempDir()
		for i := range 3 {
			s, err := pcapstore.Open(pcapstore.Config{Dir: dir, Cores: 1, BlockDuration: time.Minute, BlockBytes: 1 << 20, MaxBytes: 4 << 20})
			if err != nil {
				t.Fatal(err)
			}
			ci := gopacket.CaptureInfo{Timestamp: time.Unix(int64(1000+i*60), 0), CaptureLength: 60, Length: 60}
			if err := errors.Join(s.WritePacket(0, ci, layers.LinkTypeEthernet, make([]byte, 60)), s.Close()); err != nil {
				t.Fatal(err)
			}
		}
		c := defaultConfig()
		setup(t, "k9")
		c.Capture.Interface, c.Capture.Cores = "nic0", 1
		c.PCAP.Dir, c.PCAP.BlockSize, c.PCAP.MaxSize = dir, 1<<20, 1<<20
		c.ClickHouse.Addr = []string{"127.0.0.1"}
		n := &node{cfg: c, mgr: &managed{}}
		if err := n.open(ctx); err == nil {
			t.Fatal("opened without ClickHouse")
		}
		defer n.close()
		for _, want := range []int{3, 1} {
			if kept, _ := filepath.Glob(filepath.Join(dir, "*.pcap")); len(kept) != want {
				t.Fatalf("%d blocks, want %d", len(kept), want)
			}
			n.trimStored(ctx)
		}
	})

	t.Run("canceled start", func(t *testing.T) {
		p := setup(t, "k5")
		p.save("nic0")
		mgr, cfg := p.join()
		cctx, cancel := context.WithCancel(ctx)
		calls := 0
		_, err := openNode(cctx, mgr, cfg, func(*node, context.Context) error { calls++; cancel(); return cctx.Err() })
		if !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("calls = %d, err = %v", calls, err)
		}
	})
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

// Trying managed configs that cannot capture leaves the TTL of every table,
// and so the stored logs, alone; one that starts applies its own.
// Set OMNIEL_CLICKHOUSE and OMNIEL_CLICKHOUSE_HTTP to run; the start itself
// also needs CAP_NET_RAW.
func TestManagedTTLAppliesOnceStarted(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	const token, db, fresh = "0123456789abcdef-token", "omniel_probe_ttl1", "omniel_probe_ttl2"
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
	for _, d := range []string{db, fresh} {
		query("DROP DATABASE IF EXISTS " + d)
		t.Cleanup(func() { query("DROP DATABASE IF EXISTS " + d) })
	}
	count := func(db, where string) string {
		return query("SELECT count() FROM system.tables WHERE database = '" + db + "' AND " + where)
	}
	const pending, anyTTL = "comment = 'omniel: TTL pending'", "engine_full LIKE '% TTL %'"
	ttl := func(days int) string { return fmt.Sprintf("engine_full LIKE '%%toIntervalDay(%d)%%'", days) }
	tables := func(days int) string { return count(db, ttl(days)) }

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
	save := func(iface string, days int) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"yaml": fmt.Sprintf("capture: {interface: %s}\nclickhouse: {ttl_days: %d}", iface, days)})
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/fleet/config/global", strings.NewReader(string(body))))
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Body)
		}
	}
	// The interfaces pass the check, but capture cannot open them.
	origLookup := interfaceByName
	t.Cleanup(func() { interfaceByName = origLookup })
	interfaceByName = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Flags: net.FlagUp}, nil
	}

	base := defaultConfig()
	base.Capture.Interface, base.Capture.Cores, base.Capture.Promisc = "gone0", 1, false
	base.PCAP.Dir, base.Auth.Dir, base.API.Listen = t.TempDir(), t.TempDir(), "127.0.0.1:0"
	base.Files.Enabled, base.Files.Store, base.Files.Dir = true, true, t.TempDir()
	base.Assets.Enabled = true
	base.ClickHouse.Addr, base.ClickHouse.HTTP = []string{native}, endpoint
	base.Manager = agent.Config{URL: srv.URL, Name: "ttl1", Token: token, CASHA256: m.CAFingerprint(),
		StateDir: t.TempDir(), Heartbeat: 20 * time.Millisecond}

	save("gone1", 365)
	if err := run(ctx, base); err == nil || !strings.Contains(err.Error(), "capture gone1") {
		t.Fatalf("err = %v, want a capture failure", err)
	}
	all := count(db, pending)
	if all == "0" || count(db, anyTTL) != "0" {
		t.Fatalf("%s tables wait for a TTL, %s have the TTL of a config that did not start", all, count(db, anyTTL))
	}
	// Give them a TTL like an earlier start.
	earlier := &node{cfg: base}
	earlier.cfg.Capture.Interface = "gone1"
	earlier.cfg.ClickHouse.Database, earlier.cfg.ClickHouse.TTLDays = db, 365
	if err := earlier.open(ctx); err == nil || !strings.Contains(err.Error(), "capture gone1") {
		t.Fatalf("err = %v, want a capture failure", err)
	}
	if err := earlier.close(); err != nil {
		t.Fatal(err)
	}
	if got := tables(365); got != all || count(db, pending) != "0" {
		t.Fatalf("%s of %s tables have a TTL, %s wait for one", got, all, count(db, pending))
	}
	query("INSERT INTO " + db + ".conn (ts) SELECT now() - INTERVAL 60 DAY FROM numbers(50)")

	// A shorter retention waits for a restart, then a newer version comes.
	save("gone2", 30)
	mgr, _, err := joinManager(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	mgr.agent.Applied(mgr.latest, []string{"capture.interface", "clickhouse.ttl_days"}, nil)
	save("gone3", 365)
	err = run(ctx, base)
	for _, iface := range []string{"gone3", "gone2", "gone0"} {
		if err == nil || !strings.Contains(err.Error(), "capture "+iface) {
			t.Fatalf("err = %v, want a capture failure of %s", err, iface)
		}
	}
	if got := tables(365); got != all {
		t.Errorf("%s of %s tables kept their TTL", got, all)
	}
	query("OPTIMIZE TABLE " + db + ".conn FINAL")
	if got := query("SELECT count() FROM " + db + ".conn"); got != "50" {
		t.Errorf("%s of 50 rows left", got)
	}

	// New tables get the TTL of the config that captures before anything is
	// stored in them, or the start fails. A later local fallback keeps it.
	const early = "omniel_probe_ttl3"
	query("DROP DATABASE IF EXISTS " + early)
	t.Cleanup(func() { query("DROP DATABASE IF EXISTS " + early) })
	stopped := base
	stopped.Manager.Name, stopped.Manager.StateDir = "ttl3", t.TempDir()
	stopped.ClickHouse.TTLDays = 30
	// open is node.open as if capture opened, except on up1 while down.
	down, settleCtx := false, ctx
	open := func(n *node, ctx context.Context) error {
		if down && n.cfg.Capture.Interface == "up1" {
			return &captureStartError{errors.New("down")}
		}
		err := n.open(ctx)
		var capErr *captureStartError
		if errors.As(err, &capErr) {
			return n.settleTTL(settleCtx)
		}
		return err
	}
	startManaged := func() (*node, error) {
		t.Helper()
		mgr, cfg, err := joinManager(ctx, stopped)
		if err != nil {
			t.Fatal(err)
		}
		return openNode(ctx, mgr, cfg, open)
	}
	save("up1", 365)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	settleCtx = canceled
	if _, err := startManaged(); err == nil || !strings.Contains(err.Error(), "clickhouse.ttl_days") {
		t.Fatalf("err = %v, want a failure to set the TTL of new tables", err)
	}
	if got := count(early, pending); got != all {
		t.Fatalf("%s of %s tables wait for a TTL", got, all)
	}
	settleCtx = ctx
	for i := range 3 {
		n, err := startManaged()
		if err != nil {
			t.Fatal(err)
		}
		if local := n.mgr.boot.Version == 0; local != down {
			t.Fatalf("start %d: managed version %d", i, n.mgr.boot.Version)
		}
		if got := count(early, ttl(365)); got != all || count(early, pending) != "0" {
			t.Errorf("start %d: %s of %s tables have the TTL the probe first started with", i, got, all)
		}
		if down {
			n.applyTTL(ctx)
		} else {
			query("INSERT INTO " + early + ".alerts (ts) SELECT now() - INTERVAL 60 DAY FROM numbers(50)")
		}
		if err := n.close(); err != nil {
			t.Fatal(err)
		}
		down = true
	}
	if got := count(early, ttl(365)); got != all {
		t.Errorf("%s of %s tables kept their TTL", got, all)
	}
	query("OPTIMIZE TABLE " + early + ".alerts FINAL")
	if got := query("SELECT count() FROM " + early + ".alerts"); got != "50" {
		t.Errorf("%s of 50 alerts left", got)
	}

	// start runs cfg until every table of db has a TTL of days.
	start := func(cfg Config, db string, days int) {
		t.Helper()
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- run(runCtx, cfg) }()
		for deadline := time.Now().Add(30 * time.Second); count(db, ttl(days)) != all; time.Sleep(50 * time.Millisecond) {
			select {
			case err := <-done:
				if errors.Is(err, syscall.EPERM) {
					t.Skip("the start needs CAP_NET_RAW")
				}
				t.Fatalf("stopped: %v", err)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s of %s tables have a TTL of %d days", count(db, ttl(days)), all, days)
			}
		}
		cancel() // may still be opening
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	save("lo", 90)
	start(base, db, 90)

	// On an empty database the tables get the TTL of the local config once it
	// started, not that of the managed config that failed, even if the start
	// that created them failed altogether.
	local := base
	local.Manager.Name, local.Manager.StateDir = "ttl2", t.TempDir()
	local.ClickHouse.TTLDays = 365
	save("gone4", 30)
	if err := run(ctx, local); err == nil || !strings.Contains(err.Error(), "capture gone0") {
		t.Fatalf("err = %v, want a capture failure", err)
	}
	if got := count(fresh, pending); got != all || count(fresh, anyTTL) != "0" {
		t.Fatalf("%s of %s new tables wait for a TTL, %s have one", got, all, count(fresh, anyTTL))
	}
	local.Capture.Interface = "lo"
	start(local, fresh, 365)
	query("INSERT INTO " + fresh + ".conn (ts) SELECT now() - INTERVAL 60 DAY FROM numbers(50)")
	query("OPTIMIZE TABLE " + fresh + ".conn FINAL")
	if got := query("SELECT countIf(ts < now() - INTERVAL 59 DAY) FROM " + fresh + ".conn"); got != "50" {
		t.Errorf("%s of 50 rows left", got)
	}
}
