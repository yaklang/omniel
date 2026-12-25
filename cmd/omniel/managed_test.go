package main

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/omniel/internal/agent"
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
