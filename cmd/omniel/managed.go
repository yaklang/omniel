package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"runtime/debug"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yaklang/shark"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/yaklang/omniel/internal/agent"
	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/intel"
	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/pipeline"
)

// logLevel lets log.level change without a restart.
var logLevel slog.LevelVar

// hotKeys are the managed keys applied to a running probe; any other
// changed key waits for a restart. Each applies next's value and records
// it in run.
var hotKeys = map[string]func(n *node, run *Config, next Config) error{
	"capture.bpf": func(n *node, run *Config, next Config) error {
		if err := n.engine.SetBPF(next.Capture.BPF); err != nil {
			return err
		}
		run.Capture.BPF = next.Capture.BPF
		return nil
	},
	"detect.rules": func(n *node, run *Config, next Config) error {
		n.rules.on.Store(next.Detect.Rules)
		run.Detect.Rules = next.Detect.Rules
		return nil
	},
	"log.level": func(_ *node, run *Config, next Config) error {
		if err := logLevel.UnmarshalText([]byte(next.Log.Level)); err != nil {
			return err
		}
		run.Log.Level = next.Log.Level
		return nil
	},
}

// managed connects a node to omniel-manager. The agent calls Status and
// Apply from its heartbeat goroutine only.
type managed struct {
	agent   *agent.Agent
	base    Config // file and flags, before the managed overlay
	run     Config // in effect: started with, plus hot changes
	n       *node
	eve     *detect.EveReader
	started time.Time
	prev    []capture.CoreStats
	prevAt  time.Time

	localFallback bool // preserve existing storage when no accepted revision is available
}

// joinManager enrolls with the manager if one is configured and returns
// the configuration to start with: the managed overlay on top of cfg, or
// fallbackConfig when the overlay is unusable.
func joinManager(ctx context.Context, cfg Config) (*managed, Config, error) {
	if cfg.Manager.URL == "" {
		return nil, cfg, nil
	}
	if v, ok := os.LookupEnv("OMNIEL_ENROLL_TOKEN"); ok {
		cfg.Manager.Token = v
	}
	ag, err := agent.New(cfg.Manager)
	if err != nil {
		return nil, cfg, err
	}
	m := &managed{agent: ag, base: cfg, run: cfg, started: time.Now()}
	cached := ag.CachedConfig() // Bootstrap replaces the legacy cache.
	mc, err := ag.Bootstrap(ctx)
	if err != nil {
		slog.Warn("manager unreachable, starting with the cached managed config", "url", cfg.Manager.URL, "version", mc.Version, "err", err)
	}
	if mc.Version == 0 {
		return m, cfg, nil
	}
	eff, err := overlay(cfg, mc)
	if err == nil && eff.Capture.Interface != acceptedInterface(ag, cfg) {
		err = checkInterface(eff.Capture.Interface)
	}
	version := mc.Version
	if err != nil {
		eff, version = fallbackConfig(ag, cfg, mc, cached)
		m.localFallback = version == 0
	}
	if eff.Log != cfg.Log {
		log, err := newLogger(eff.Log)
		if err != nil {
			return nil, cfg, err
		}
		slog.SetDefault(log)
	}
	ag.Applied(mc, nil, err)
	if err != nil {
		slog.Error("managed config rejected, starting with an earlier one or the local config",
			"version", mc.Version, "using", version, "database", eff.ClickHouse.Database, "err", err)
	} else {
		slog.Info("managed config loaded", "probe", ag.Name(), "version", mc.Version)
	}
	m.run = eff
	return m, eff, nil
}

// fallbackConfig is what a probe starts with when it rejects mc: the last
// managed config it accepted, or else, as version 0, cfg with the database
// mc assigns. The local ttl_days may be shorter than the one the logs there
// were kept with, so it only applies to new tables.
func fallbackConfig(ag *agent.Agent, cfg Config, mc, cached agent.ManagedConfig) (Config, uint64) {
	if last := ag.LastApplied(); last.Version != 0 {
		if eff, err := overlay(cfg, last); err == nil {
			ag.Applied(last, nil, nil)
			return eff, last.Version
		}
	}
	var doc struct {
		ClickHouse struct {
			Database string `yaml:"database"`
		} `yaml:"clickhouse"`
	}
	if err := yaml.Unmarshal([]byte(mc.YAML), &doc); err == nil && doc.ClickHouse.Database != "" {
		cfg.ClickHouse.Database = doc.ClickHouse.Database
	}
	cfg.ClickHouse.KeepTTL = true
	last := ag.LastRetention()
	if last.PCAPDir == "" && cached.Version != 0 && cached.Version != mc.Version {
		// Older probes may have only the previous download. Use its limits
		// if valid, without treating the revision as accepted.
		if prev, err := overlay(cfg, cached); err == nil {
			last = retention(prev)
		}
	}
	if last.PCAPDir == cfg.PCAP.Dir && last.BlockBytes >= pcapstore.MinFrameBlockBytes && last.BlockBytes < 4<<30 {
		cfg.PCAP.BlockSize = ByteSize(last.BlockBytes)
		cfg.PCAP.MaxSize = max(cfg.PCAP.MaxSize, ByteSize(last.PCAPBytes), cfg.PCAP.BlockSize*ByteSize(cfg.Capture.Cores))
	}
	if last.FilesDir == cfg.Files.Dir && cfg.Files.Enabled && cfg.Files.Store {
		cfg.Files.MaxSize = max(cfg.Files.MaxSize, ByteSize(last.FilesBytes))
	}
	return cfg, 0
}

func retention(cfg Config) agent.Retention {
	r := agent.Retention{PCAPDir: cfg.PCAP.Dir, PCAPBytes: int64(cfg.PCAP.MaxSize), BlockBytes: int64(cfg.PCAP.BlockSize)}
	if cfg.Files.Enabled && cfg.Files.Store {
		r.FilesDir, r.FilesBytes = cfg.Files.Dir, int64(cfg.Files.MaxSize)
	}
	return r
}

// overlay decodes the managed YAML over base, like the file over defaults.
func overlay(base Config, mc agent.ManagedConfig) (Config, error) {
	c := base
	c.ClickHouse.Addr = append([]string(nil), base.ClickHouse.Addr...)
	dec := yaml.NewDecoder(strings.NewReader(mc.YAML))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && err != io.EOF {
		return base, err
	}
	if c.Manager != base.Manager {
		return base, errors.New("the manager section cannot be managed")
	}
	// Validate before any hot key can change the running probe.
	if _, err := c.Log.parseLevel(); err != nil {
		return base, err
	}
	if err := c.validate(); err != nil {
		return base, err
	}
	// Sources of the local file alone must not block unrelated changes: a
	// running engine keeps its indicators while such a file is unreadable.
	if !reflect.DeepEqual(c.Intel, base.Intel) {
		if err := intel.ValidateSources(c.Intel); err != nil {
			return base, err
		}
	}
	return c, nil
}

// acceptedInterface returns the capture interface of the last managed config
// the probe accepted, or else of its local config. A new managed config that
// keeps it is not checked, so unrelated changes apply while it is down.
func acceptedInterface(ag *agent.Agent, base Config) string {
	if ag != nil {
		if last := ag.LastApplied(); last.Version != 0 {
			if c, err := overlay(base, last); err == nil {
				return c.Capture.Interface
			}
		}
	}
	return base.Capture.Interface
}

// changedKeys lists the YAML keys whose values differ between a and b.
func changedKeys(a, b reflect.Value, prefix string, out *[]string) {
	t := a.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}
		key := prefix + name
		if f.Type.Kind() == reflect.Struct {
			changedKeys(a.Field(i), b.Field(i), key+".", out)
		} else if !reflect.DeepEqual(a.Field(i).Interface(), b.Field(i).Interface()) {
			*out = append(*out, key)
		}
	}
}

func diff(a, b Config) []string {
	var out []string
	changedKeys(reflect.ValueOf(a), reflect.ValueOf(b), "", &out)
	sort.Strings(out)
	return out
}

// Apply applies the hot keys of a new managed config and reports the
// keys left for a restart.
func (m *managed) Apply(mc agent.ManagedConfig) ([]string, error) {
	next, err := overlay(m.base, mc)
	if err != nil {
		return nil, err
	}
	if name := next.Capture.Interface; name != m.run.Capture.Interface || name != acceptedInterface(m.agent, m.base) {
		if err := checkInterface(name); err != nil {
			return nil, err
		}
	}
	for _, k := range diff(m.run, next) {
		// Keep the running interface's filter until a restart switches interfaces.
		if k == "capture.bpf" && next.Capture.Interface != m.run.Capture.Interface {
			continue
		}
		if apply := hotKeys[k]; apply != nil {
			if err := apply(m.n, &m.run, next); err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			slog.Info("managed key applied", "key", k)
		}
	}
	run := m.run
	if run.ClickHouse.KeepTTL {
		run.ClickHouse.TTLDays = -1 // the tables may have any TTL until a restart sets it
	}
	return diff(run, next), nil
}

func (m *managed) ExportPCAP(ctx context.Context, dst io.Writer, q pcapstore.Query) error {
	return m.n.pcaps.Export(ctx, dst, q)
}

// Status reports totals and the rates since the previous heartbeat.
func (m *managed) Status(ctx context.Context) agent.Heartbeat {
	n, now := m.n, time.Now()
	host, _ := os.Hostname()
	hb := agent.Heartbeat{Version: buildVersion(), Hostname: host, StartedAt: m.started, Interface: m.run.Capture.Interface}
	if m.eve != nil {
		until := m.eve.CaughtUp()
		hb.AlertsUntil = &until
	}
	cur := n.engine.Stats()
	dt := now.Sub(m.prevAt).Seconds()
	var tot, last capture.CoreStats
	for i, s := range cur {
		c := coreStats(s)
		tot.Add(s)
		if i < len(m.prev) && dt > 0 {
			p := m.prev[i]
			last.Add(p)
			c.PPS = float64(s.Packets-p.Packets) / dt
			c.Load = float64(s.BusyNs-p.BusyNs) / 1e9 / dt
		}
		hb.Cores = append(hb.Cores, c)
	}
	if len(m.prev) > 0 && dt > 0 {
		packets, drops := tot.Packets-last.Packets, tot.Drops-last.Drops
		hb.PPS = float64(packets) / dt
		hb.BPS = float64(tot.Bytes-last.Bytes) * 8 / dt
		if packets+drops > 0 {
			hb.DropRate = float64(drops) / float64(packets+drops)
		}
	}
	m.prev, m.prevAt = cur, now

	hb.Disk = agent.Disk{Path: m.run.PCAP.Dir, MaxBytes: int64(m.run.PCAP.MaxSize)}
	var fs unix.Statfs_t
	if unix.Statfs(m.run.PCAP.Dir, &fs) == nil {
		hb.Disk.TotalBytes, hb.Disk.FreeBytes = fs.Blocks*uint64(fs.Bsize), fs.Bavail*uint64(fs.Bsize)
	}

	st := n.ch.Stats()
	hb.ClickHouse = agent.ClickHouseStatus{Database: m.run.ClickHouse.Database, OK: true,
		Rows: st.Rows, DroppedRows: st.DroppedRows, FailedRows: st.FailedRows}
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := n.store.Health(hctx); err != nil {
		hb.ClickHouse.OK, hb.ClickHouse.Error = false, err.Error()
	}
	return hb
}

// coreStats converts the totals of one core for the heartbeat.
func coreStats(s capture.CoreStats) agent.CoreStats {
	return agent.CoreStats{Core: s.Core, Packets: s.Packets, Bytes: s.Bytes, Drops: s.Drops, Events: s.Events,
		Flows: s.Flows, Active: s.Active, FeedErrors: s.FeedErrors, SinkErrors: s.SinkErrors}
}

func buildVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	v := bi.Main.Version
	for _, s := range bi.Settings {
		switch {
		case s.Key == "vcs.revision" && len(s.Value) >= 12:
			v += " " + s.Value[:12]
		case s.Key == "vcs.modified" && s.Value == "true":
			v += "-dirty"
		}
	}
	return v
}

// ruleSwitch turns the built-in rules on and off while capture runs.
type ruleSwitch struct {
	on     atomic.Bool
	engine *detect.Engine
}

func newRuleSwitch(sink detect.AlertSink, on bool) *ruleSwitch {
	s := &ruleSwitch{engine: detect.NewEngine(sink, detect.BuiltinRules())}
	s.on.Store(on)
	return s
}

func (s *ruleSwitch) WriteEvent(core int, e *shark.Event) error {
	if !s.on.Load() {
		return nil
	}
	return s.engine.WriteEvent(core, e)
}

func (s *ruleSwitch) WriteFlow(core int, r *pipeline.FlowRecord) error {
	if !s.on.Load() {
		return nil
	}
	return s.engine.WriteFlow(core, r)
}

func (s *ruleSwitch) Close() error { return s.engine.Close() }

func (m *managed) ReplaceIndicators(data []byte) error {
	_, err := m.n.feed.Replace(data)
	return err
}
