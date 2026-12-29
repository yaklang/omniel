package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yaklang/omniel/internal/agent"
	"github.com/yaklang/omniel/internal/auth"
	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/intel"
	"github.com/yaklang/omniel/internal/notify"
	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
)

// Config is the YAML configuration file. See deploy/omniel.example.yaml.
type Config struct {
	Capture    CaptureConfig    `yaml:"capture"`
	PCAP       PCAPConfig       `yaml:"pcap"`
	ClickHouse ClickHouseConfig `yaml:"clickhouse"`
	Detect     DetectConfig     `yaml:"detect"`
	Notify     notify.Config    `yaml:"notify"`
	API        APIConfig        `yaml:"api"`
	Log        LogConfig        `yaml:"log"`
	Intel      []intel.Source   `yaml:"intel"`
	Auth       auth.Config      `yaml:"auth"`
	Manager    agent.Config     `yaml:"manager"`
	Assets     AssetsConfig     `yaml:"assets"`
	Files      FilesConfig      `yaml:"files"`

	KeepStored bool `yaml:"-"` // leave stored packets and files beyond the size limits, see localFallbackConfig
}

type CaptureConfig struct {
	Interface    string        `yaml:"interface"`
	Cores        int           `yaml:"cores"`
	FanoutID     uint16        `yaml:"fanout_id"`
	Promisc      bool          `yaml:"promisc"`
	RingBlock    ByteSize      `yaml:"ring_block_size"`
	RingBlocks   int           `yaml:"ring_blocks"`
	BlockTimeout time.Duration `yaml:"ring_block_timeout"`
	MaxTCPFlows  int           `yaml:"max_tcp_flows"`
	MaxFlows     int           `yaml:"max_other_flows"`
	TCPIdle      time.Duration `yaml:"tcp_idle_timeout"`
	FlowIdle     time.Duration `yaml:"other_idle_timeout"`
	BPF          string        `yaml:"bpf"`
}

type PCAPConfig struct {
	Dir           string        `yaml:"dir"`
	MaxSize       ByteSize      `yaml:"max_size"`
	BlockSize     ByteSize      `yaml:"block_size"`
	BlockDuration time.Duration `yaml:"block_duration"`
}

type ClickHouseConfig struct {
	Addr          []string      `yaml:"addr"`
	HTTP          string        `yaml:"http"`
	Database      string        `yaml:"database"`
	Username      string        `yaml:"username"`
	Password      string        `yaml:"password"`
	TTLDays       int           `yaml:"ttl_days"`
	KeepTTL       bool          `yaml:"-"` // leave the TTL of existing tables alone, see fallbackConfig
	BatchRows     int           `yaml:"batch_rows"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	Writers       int           `yaml:"writers"`
	// ProtocolEventsPerSec caps protocol_events rows per protocol, capture
	// core and second; 0 disables the table.
	ProtocolEventsPerSec int `yaml:"protocol_events_per_sec"`
}

type DetectConfig struct {
	Rules      bool   `yaml:"rules"`
	Eve        string `yaml:"eve"`
	Checkpoint string `yaml:"eve_checkpoint"`
}

type AssetsConfig struct {
	Enabled            bool           `yaml:"enabled"`
	Networks           []netip.Prefix `yaml:"networks"`
	TrustedDHCPServers []netip.Addr   `yaml:"trusted_dhcp_servers"`
	TrustedDHCPRelays  []netip.Addr   `yaml:"trusted_dhcp_relays"`
	FlushInterval      time.Duration  `yaml:"flush_interval"`
	MaxHosts           int            `yaml:"max_hosts_per_core"`
}

type FilesConfig struct {
	Enabled     bool     `yaml:"enabled"`
	Store       bool     `yaml:"store"`
	Dir         string   `yaml:"dir"`
	MaxSize     ByteSize `yaml:"max_size"`
	MaxFileSize ByteSize `yaml:"max_file_size"`
	MIME        []string `yaml:"mime"`
	Protocols   []string `yaml:"protocols"`
}

type APIConfig struct {
	Listen string `yaml:"listen"`
	// DebugListen serves /debug/vars and /debug/pprof/ over plain HTTP
	// without login, so it must be a loopback address. Empty disables it.
	DebugListen string `yaml:"debug_listen"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

func defaultConfig() Config {
	return Config{
		Capture: CaptureConfig{
			Cores:       min(runtime.NumCPU(), capture.MaxCores),
			FanoutID:    capture.DefaultFanoutID,
			Promisc:     true,
			RingBlock:   1 << 20,
			RingBlocks:  64,
			MaxTCPFlows: 1 << 20,
			MaxFlows:    1 << 20,
		},
		PCAP: PCAPConfig{
			Dir:           "/var/lib/omniel/pcap",
			MaxSize:       100 << 30,
			BlockSize:     256 << 20,
			BlockDuration: time.Minute,
		},
		ClickHouse: ClickHouseConfig{
			Addr:     []string{"127.0.0.1:9000"},
			HTTP:     "http://127.0.0.1:8123",
			Database: "omniel",
			Username: "default",
			TTLDays:  30,

			ProtocolEventsPerSec: 10,
		},
		Detect: DetectConfig{Rules: true, Checkpoint: "/var/lib/omniel/eve.pos"},
		Notify: notify.DefaultConfig(),
		API:    APIConfig{Listen: "127.0.0.1:8080"},
		Log:    LogConfig{Level: "info", Format: "text"},
		Auth:   auth.DefaultConfig(),
		Assets: AssetsConfig{
			Enabled: true,
			Networks: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
				netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"),
				netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
			},
			FlushInterval: 10 * time.Second,
			MaxHosts:      1 << 16,
		},
		Files: FilesConfig{
			Enabled:     true,
			Dir:         "/var/lib/omniel/files",
			MaxSize:     10 << 30,
			MaxFileSize: 16 << 20,
			MIME:        []string{},
			Protocols:   []string{},
		},
	}
}

// load decodes the YAML file at path over c. Unknown keys are errors.
func (c *Config) load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && err != io.EOF {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func (c *Config) validate() error {
	var errs []error
	check := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	check(c.Capture.Interface != "", "capture.interface is required")
	check(c.Capture.Cores > 0, "capture.cores must be positive")
	check(c.Capture.Cores <= capture.MaxCores, "capture.cores must be at most %d", capture.MaxCores)
	check(c.Capture.MaxTCPFlows >= c.Capture.Cores && c.Capture.MaxFlows >= c.Capture.Cores, "capture flow limits must be at least one flow per core")
	check(c.Capture.TCPIdle >= 0, "capture.tcp_idle_timeout must not be negative")
	check(c.Capture.FlowIdle >= 0, "capture.other_idle_timeout must not be negative")
	check(c.PCAP.Dir != "", "pcap.dir is required")
	check(c.PCAP.BlockSize >= pcapstore.MinFrameBlockBytes, "pcap.block_size must be at least %d bytes to hold a frame of any size", pcapstore.MinFrameBlockBytes)
	check(c.PCAP.MaxSize >= c.PCAP.BlockSize*ByteSize(c.Capture.Cores),
		"pcap.max_size (%s) must hold one pcap.block_size (%s) per core (%d)", c.PCAP.MaxSize, c.PCAP.BlockSize, c.Capture.Cores)
	check(c.PCAP.BlockSize < 4<<30, "pcap.block_size must be below 4GiB")
	check(c.PCAP.BlockDuration > 0, "pcap.block_duration must be positive")
	check(len(c.ClickHouse.Addr) > 0, "clickhouse.addr is required")
	check(c.ClickHouse.HTTP != "", "clickhouse.http is required")
	check(c.ClickHouse.TTLDays >= 0, "clickhouse.ttl_days must not be negative")
	check(c.ClickHouse.TTLDays <= clickhouse.MaxTTLDays, "clickhouse.ttl_days must be at most %d, use 0 to keep logs forever", clickhouse.MaxTTLDays)
	if err := capture.CheckBPF(c.Capture.Interface, c.Capture.BPF); err != nil {
		errs = append(errs, fmt.Errorf("capture.bpf: %w", err))
	}
	if err := capture.CheckRing(int(c.Capture.RingBlock), c.Capture.RingBlocks); err != nil {
		errs = append(errs, fmt.Errorf("capture: %w", err))
	}
	check(c.API.Listen != "", "api.listen is required")
	if err := checkListen(c.API.Listen); c.API.Listen != "" && err != nil {
		errs = append(errs, fmt.Errorf("api.listen: %w", err))
	}
	if a := c.API.DebugListen; a != "" {
		check(isLoopback(a), "api.debug_listen must be a loopback address")
		if err := checkListen(a); err != nil {
			errs = append(errs, fmt.Errorf("api.debug_listen: %w", err))
		}
	}
	for _, addr := range c.Assets.TrustedDHCPServers {
		check(addr.Is4() && addr.IsGlobalUnicast(), "assets.trusted_dhcp_servers: expected a unicast IPv4 address, got %s", addr)
	}
	for _, addr := range c.Assets.TrustedDHCPRelays {
		check(addr.Is4() && addr.IsGlobalUnicast(), "assets.trusted_dhcp_relays: expected a unicast IPv4 address, got %s", addr)
	}
	if f := c.Files; f.Enabled && f.Store {
		check(f.Dir != "", "files.dir is required with files.store")
		check(f.MaxFileSize > 0 && f.MaxFileSize <= f.MaxSize, "files.max_file_size must be positive and at most files.max_size")
		check(f.MaxFileSize < 1<<31, "files.max_file_size must be below 2GiB")
		for _, p := range f.Protocols {
			check(p == "http" || p == "smb2" || p == "ftp" || p == "tftp", "files.protocols: %q is not http, smb2, ftp or tftp", p)
		}
	}
	if err := c.Notify.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.Auth.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ByteSize is a byte count written as a number or with a binary unit
// suffix: 512MiB, 100GiB, 2TiB.
type ByteSize int64

var byteUnits = []struct {
	suffix string
	shift  uint
}{{"TiB", 40}, {"GiB", 30}, {"MiB", 20}, {"KiB", 10}, {"B", 0}}

func parseByteSize(s string) (ByteSize, error) {
	s = strings.TrimSpace(s)
	shift := uint(0)
	for _, u := range byteUnits {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			s, shift = strings.TrimSpace(num), u.shift
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > (1<<62)>>shift {
		return 0, fmt.Errorf("invalid size %q (use e.g. 512MiB, 100GiB)", s)
	}
	return ByteSize(n << shift), nil
}

func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	v, err := parseByteSize(n.Value)
	*b = v
	return err
}

func (b *ByteSize) Set(s string) error {
	v, err := parseByteSize(s)
	*b = v
	return err
}

// addrList is a comma-separated flag value.
type addrList []string

func (a *addrList) Set(s string) error {
	*a = strings.Split(s, ",")
	return nil
}

func (a *addrList) String() string { return strings.Join(*a, ",") }

func (b ByteSize) String() string {
	for _, u := range byteUnits {
		if b > 0 && b%(1<<u.shift) == 0 {
			return strconv.FormatInt(int64(b>>u.shift), 10) + u.suffix
		}
	}
	return "0"
}

var (
	hostName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$`)
	numeric  = regexp.MustCompile(`^[0-9.]+$`)
)

// checkListen checks the form of a listen address without resolving the host.
func checkListen(hostport string) error {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return err
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return err
	}
	if host == "" {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if hostport[0] == '[' || len(host) > 253 || numeric.MatchString(host) || !hostName.MatchString(host) {
		return fmt.Errorf("invalid host %q", host)
	}
	return nil
}

func isLoopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}
