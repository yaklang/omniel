package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/yaklang/omniel/internal/agent"
	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pcapstore"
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
		{"-i", "eth1", "-ttl-days", "-1"},
		{"-i", "eth1", "-ttl-days", "10001"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}

func TestParseArgsLongestRetention(t *testing.T) {
	if _, err := parseArgs([]string{"-i", "eth1", "-ttl-days", "10000"}); err != nil {
		t.Fatal(err)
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

func TestRingConfig(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	page := os.Getpagesize()
	for _, tc := range []struct {
		size   string
		blocks int
		bad    string // offending key, empty if valid
	}{
		{"0", 0, ""}, // defaults
		{fmt.Sprint(page), 1, ""},
		{fmt.Sprint(3 * page), 5, ""},
		{"1MiB", 64, ""},
		{"1000", 64, "ring_block_size"},
		{"2048", 64, "ring_block_size"},
		{fmt.Sprint(page + 2048), 64, "ring_block_size"},
		{"2GiB", 1, "ring_block_size"},
		{"4GiB", 1, "ring_block_size"},
		{"1MiB", 1 << 23, "ring_blocks"}, // 2^32 frames
		{"0", 1 << 23, "ring_blocks"},
	} {
		doc := fmt.Sprintf("capture:\n  ring_block_size: %s\n  ring_blocks: %d\n", tc.size, tc.blocks)
		_, err := overlay(base, agent.ManagedConfig{YAML: doc})
		if tc.bad == "" && err != nil || tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad+" ")) {
			t.Errorf("%q: %v, want error about %q", doc, err, tc.bad)
		}
	}
}

func TestBlockSizeConfig(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	base.Capture.Cores = 1
	for size, ok := range map[string]bool{"0": false, "1": false, "1KiB": false, "262207": false, "262208": true, "1MiB": true} {
		c, err := overlay(base, agent.ManagedConfig{YAML: "pcap: {block_size: " + size + "}"})
		if !ok {
			if err == nil || !strings.Contains(err.Error(), "pcap.block_size ") {
				t.Errorf("%s: %v, want error about pcap.block_size", size, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", size, err)
			continue
		}
		// An accepted size stores the largest frame.
		s, err := pcapstore.Open(pcapstore.Config{Dir: t.TempDir(), Cores: 1, BlockDuration: c.PCAP.BlockDuration,
			BlockBytes: int64(c.PCAP.BlockSize), MaxBytes: int64(c.PCAP.MaxSize)})
		if err != nil {
			t.Errorf("%s: %v", size, err)
			continue
		}
		frame := make([]byte, 256<<10)
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(1, 0), CaptureLength: len(frame), Length: len(frame)}
		if err := s.WritePacket(0, ci, layers.LinkTypeEthernet, frame); err != nil {
			t.Errorf("%s: %v", size, err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestCoresLimit(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	if _, err := overlay(base, agent.ManagedConfig{YAML: "capture: {cores: 256}"}); err != nil {
		t.Errorf("256 cores: %v", err)
	}
	if _, err := overlay(base, agent.ManagedConfig{YAML: "capture: {cores: 257}"}); err == nil || !strings.Contains(err.Error(), "capture.cores ") {
		t.Errorf("257 cores: %v, want error about capture.cores", err)
	}
}

func TestIdleTimeoutConfig(t *testing.T) {
	base := defaultConfig()
	base.Capture.Interface = "eth1"
	for _, key := range []string{"tcp_idle_timeout", "other_idle_timeout"} {
		if _, err := overlay(base, agent.ManagedConfig{YAML: "capture: {" + key + ": 0s}"}); err != nil {
			t.Errorf("%s 0s: %v", key, err)
		}
		if _, err := overlay(base, agent.ManagedConfig{YAML: "capture: {" + key + ": -1s}"}); err == nil || !strings.Contains(err.Error(), "capture."+key+" ") {
			t.Errorf("%s -1s: %v, want error about the key", key, err)
		}
	}
}

func TestCaptureErrorHint(t *testing.T) {
	c := CaptureConfig{Interface: "eth1", FanoutID: 7}
	for _, tc := range []struct {
		err  error
		hint string
	}{
		{fmt.Errorf("core 0: %w: %w", capture.ErrFanout, syscall.EINVAL), "fanout_id 7"},
		{fmt.Errorf("core 0: %w: %w", capture.ErrFanout, syscall.ENOSPC), "at most 256 sockets"},
		{fmt.Errorf("core 0: PACKET_RX_RING: %w", syscall.EINVAL), ""},
		{fmt.Errorf("packet socket: %w", syscall.EPERM), "CAP_NET_RAW"},
	} {
		got := captureError(c, tc.err)
		if !errors.Is(got, tc.err) || !strings.Contains(got.Error(), tc.hint) || tc.hint == "" && strings.Contains(got.Error(), "(") {
			t.Errorf("%v: got %q, want hint %q", tc.err, got, tc.hint)
		}
	}
}

func TestLongVLANBPFConfig(t *testing.T) {
	buildExpr := func(n int) string {
		addrs := make([]string, n)
		for i := 0; i < n; i++ {
			addrs[i] = fmt.Sprintf("10.%d.%d.%d", i%17, i/127, 1+i%127)
		}
		return "(ip host " + strings.Join(addrs, " or ") + ")"
	}
	base := defaultConfig()
	base.Capture.Interface = "lo"
	for _, expr := range []string{
		"vlan 10 and " + buildExpr(600),
		buildExpr(600) + " or (vlan 10 and udp port 53)",
	} {
		if _, err := overlay(base, agent.ManagedConfig{YAML: fmt.Sprintf("capture:\n  bpf: %q\n", expr)}); err != nil {
			t.Errorf("600-host VLAN YAML rejected: %v", err)
		}
	}
	if _, err := overlay(base, agent.ManagedConfig{YAML: fmt.Sprintf("capture:\n  bpf: %q\n", "vlan 10 and "+buildExpr(1500))}); err == nil || !strings.Contains(err.Error(), "capture.bpf:") {
		t.Fatalf("1500-host VLAN YAML: got %v, want capture.bpf limit error", err)
	}
}

func TestDHCPTrustConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, tc := range []struct {
		server, relay string
		valid         bool
	}{
		{"192.0.2.254", "192.0.2.1", true},
		{"::1", "192.0.2.1", false},
		{"192.0.2.254", "0.0.0.0", false},
	} {
		data := fmt.Sprintf("assets:\n  trusted_dhcp_servers: [%s]\n  trusted_dhcp_relays: [%s]\n", tc.server, tc.relay)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := parseArgs([]string{"-i", "eth1", "-config", path}); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
