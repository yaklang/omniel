package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/capture"
)

func TestParseArgsFlagsOverrideFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "omniel.yaml")
	yaml := `
capture:
  interface: eth1
  cores: 4
pcap:
  max_size: 2TiB
  block_size: 512MiB
  block_duration: 30s
clickhouse:
  addr: [ch1:9000]
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseArgs([]string{"-config", path, "-cores", "8", "-clickhouse", "a:9000,b:9000", "-pcap-max", "4TiB"})
	if err != nil {
		t.Fatal(err)
	}
	c := cfg
	if c.Capture.Interface != "eth1" || c.Capture.Cores != 8 || c.PCAP.MaxSize != 4<<40 || c.PCAP.BlockSize != 512<<20 ||
		c.PCAP.BlockDuration != 30*time.Second || strings.Join(c.ClickHouse.Addr, ",") != "a:9000,b:9000" ||
		c.ClickHouse.TTLDays != 30 {
		t.Fatalf("config %+v", c)
	}
}

func TestParseArgsRejects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "omniel.yaml")
	os.WriteFile(path, []byte("capture:\n  interfase: eth1\n"), 0o600)
	debug := filepath.Join(t.TempDir(), "debug.yaml")
	os.WriteFile(debug, []byte("api:\n  debug_listen: 0.0.0.0:6060\n"), 0o600)
	for _, args := range [][]string{
		{},                // no interface
		{"-config", path}, // unknown key
		{"-i", "eth1", "-cores", "64", "-pcap-max", "1GiB"}, // less than one block per core
		{"-i", "eth1", "-pcap-max", "10XB"},
		{"-i", "eth1", "-config", debug}, // debug endpoints off loopback
	} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}

func TestByteSize(t *testing.T) {
	for in, want := range map[string]ByteSize{"0": 0, "4096": 4096, "1KiB": 1024, "512MiB": 512 << 20, "100 GiB": 100 << 30, "2TiB": 2 << 40} {
		got, err := parseByteSize(in)
		if err != nil || got != want {
			t.Errorf("%q = %d, %v; want %d", in, got, err, want)
		}
		if again, _ := parseByteSize(got.String()); again != got {
			t.Errorf("%q round trip %s", in, got)
		}
	}
}

func TestExampleConfig(t *testing.T) {
	cfg, err := parseArgs([]string{"-config", "../../deploy/omniel.example.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if def := defaultConfig(); cfg.PCAP != def.PCAP || cfg.Capture.FanoutID != def.Capture.FanoutID || cfg.API != def.API ||
		!reflect.DeepEqual(cfg.Assets, def.Assets) || !reflect.DeepEqual(cfg.Files, def.Files) {
		t.Fatalf("example drifted from defaults: %+v", cfg)
	}
	if cfg.Manager.URL != "" {
		t.Fatalf("example enrolls with %s; it must run standalone as installed", cfg.Manager.URL)
	}
}

func TestNotifyConfigParse(t *testing.T) {
	validPath := filepath.Join(t.TempDir(), "valid.yaml")
	validYAML := `
capture:
  interface: eth1
notify:
  dedup_window: 30s
  rate_limit: 5
  filter:
    min_severity: medium
    sources: [rule, suricata]
  channels:
    - name: local-wh
      type: webhook
      url: http://127.0.0.1:25001/alerts
    - name: local-syslog
      type: syslog
      address: 127.0.0.1:25002
      network: udp
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseArgs([]string{"-config", validPath})
	if err != nil {
		t.Fatalf("valid notify config failed: %v", err)
	}
	if len(cfg.Notify.Channels) != 2 || cfg.Notify.DedupWindow != 30*time.Second || cfg.Notify.RateLimit != 5 {
		t.Fatalf("unexpected notify config: %+v", cfg.Notify)
	}

	invalidPath := filepath.Join(t.TempDir(), "invalid.yaml")
	invalidYAML := `
capture:
  interface: eth1
notify:
  channels:
    - name: broken
      type: feishu
`
	if err := os.WriteFile(invalidPath, []byte(invalidYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseArgs([]string{"-config", invalidPath}); err == nil {
		t.Fatalf("expected validation error for feishu channel without url")
	}
}

func TestFanoutIDConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "omniel.yaml")
	for in, want := range map[string]uint16{"": capture.DefaultFanoutID, "  fanout_id: 0\n": 0, "  fanout_id: 7\n": 7} {
		if err := os.WriteFile(path, []byte("capture:\n  interface: eth1\n"+in), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := parseArgs([]string{"-config", path})
		if err != nil || cfg.Capture.FanoutID != want {
			t.Errorf("%q: fanout ID %d, %v; want %d", in, cfg.Capture.FanoutID, err, want)
		}
	}
}
