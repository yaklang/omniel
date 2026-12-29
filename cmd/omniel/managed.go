package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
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
	started time.Time
	prev    []capture.CoreStats
	prevAt  time.Time

	// Startup only.
	latest    agent.ManagedConfig   // newest managed config, version 0 if none
	latestErr error                 // why latest was given up
	boot      agent.ManagedConfig   // what run comes from, version 0 for the local config
	earlier   []agent.ManagedConfig // left to try before the local config
	refs      []string              // interfaces of the configs known before latest
	localUsed bool
	failed    []Config // their capture settings did not open
}

// joinManager enrolls with the manager if one is configured and returns
// the configuration to start with: the managed overlay on top of cfg, or
// the first usable fallback when the overlay is unusable.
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
	mc, err := ag.Bootstrap(ctx)
	if err != nil {
		slog.Warn("manager unreachable, starting with the cached managed config", "url", cfg.Manager.URL, "version", mc.Version, "err", err)
	}
	if mc.Version == 0 {
		return m, cfg, nil
	}
	m.latest, m.boot = mc, mc
	for _, c := range []agent.ManagedConfig{ag.LastApplied(), ag.LastStarted()} {
		if c.Version != 0 && c != mc && !slices.Contains(m.earlier, c) {
			m.earlier = append(m.earlier, c)
		}
	}
	m.refs = managedRefInterfaces(ag, cfg)
	eff, err := overlayFor(cfg, mc, m.refs...)
	if err != nil {
		m.latestErr = err
		eff, _ = m.nextFallback() // the local config is always left
	}
	if eff.Log != cfg.Log {
		log, err := newLogger(eff.Log)
		if err != nil {
			return nil, cfg, err
		}
		slog.SetDefault(log)
	}
	ag.Starting(mc, m.boot, err)
	if err != nil {
		slog.Error("managed config rejected, starting with an earlier one or the local config",
			"version", mc.Version, "using", m.boot.Version, "database", eff.ClickHouse.Database, "err", err)
	} else {
		slog.Info("managed config loaded", "probe", ag.Name(), "version", mc.Version)
	}
	m.run = eff
	return m, eff, nil
}

func managedRefInterfaces(ag *agent.Agent, base Config) []string {
	var refs []string
	for _, cand := range []agent.ManagedConfig{ag.LastApplied(), ag.LastStarted()} {
		if cand.Version == 0 {
			continue
		}
		if prev, err := overlay(base, cand); err == nil {
			refs = append(refs, prev.Capture.Interface)
		}
	}
	if len(refs) == 0 {
		refs = append(refs, base.Capture.Interface)
	}
	return refs
}

// nextFallback returns what a probe starts with when it gives up the latest
// managed config, and on later calls when that did not open either: the last
// managed config it accepted, then the last one it ran with, then the local
// config with the database the latest one assigns.
func (m *managed) nextFallback() (Config, bool) {
	refs := append([]string{m.base.Capture.Interface}, m.refs...)
	for len(m.earlier) > 0 {
		mc := m.earlier[0]
		m.earlier = m.earlier[1:]
		if eff, err := overlayFor(m.base, mc, refs...); err == nil && !m.hasFailed(eff) {
			m.boot = mc
			return eff, true
		}
	}
	if m.localUsed {
		return Config{}, false
	}
	m.localUsed = true
	eff := localFallbackConfig(m.base, m.latest, m.agent.LastStarted(), m.agent.LastApplied())
	if m.hasFailed(eff) {
		return Config{}, false
	}
	// Tables may still wait for the TTL of an earlier start that stored logs.
	if days, ok := m.agent.Retention(eff.ClickHouse.Database); ok {
		eff.ClickHouse.TTLDays = days
	}
	m.boot = agent.ManagedConfig{}
	return eff, true
}

// hasFailed reports whether the capture settings of c already failed to open.
func (m *managed) hasFailed(c Config) bool {
	return slices.ContainsFunc(m.failed, func(f Config) bool { return reflect.DeepEqual(f.Capture, c.Capture) })
}

// localFallbackConfig is cfg with the database mc assigns. The local ttl_days
// may be shorter than the one the logs there were kept with, so it only
// applies to new tables, including those left by starts that failed, and only
// in a database the probe never started with (see nextFallback). Likewise the
// local size limits may be smaller than those the stored packets and files
// were kept under, so these stay, and the limits of started, which the probe
// last ran with, go on in the same directories. Releases without started.json
// only left applied, which may have been waiting for a restart: it can raise
// the local limits, not lower them.
func localFallbackConfig(cfg Config, mc, started, applied agent.ManagedConfig) Config {
	var doc struct {
		ClickHouse struct {
			Database string `yaml:"database"`
		} `yaml:"clickhouse"`
	}
	if err := yaml.Unmarshal([]byte(mc.YAML), &doc); err == nil && doc.ClickHouse.Database != "" {
		cfg.ClickHouse.Database = doc.ClickHouse.Database
	}
	cfg.ClickHouse.KeepTTL = true
	cfg.KeepStored = true

	last := started
	if last.Version == 0 {
		last = applied
	}
	var kept struct {
		PCAP  PCAPConfig `yaml:"pcap"`
		Files struct {
			Dir     string   `yaml:"dir"`
			MaxSize ByteSize `yaml:"max_size"`
		} `yaml:"files"`
	}
	kept.PCAP, kept.Files.Dir, kept.Files.MaxSize = cfg.PCAP, cfg.Files.Dir, cfg.Files.MaxSize
	if err := yaml.Unmarshal([]byte(last.YAML), &kept); err != nil {
		return cfg
	}
	if sameDir(kept.PCAP.Dir, cfg.PCAP.Dir) {
		// The store counts whole blocks, so the block size belongs to the limit.
		if started.Version != 0 {
			kept.PCAP.Dir = cfg.PCAP.Dir
			cfg.PCAP = kept.PCAP
		} else {
			cfg.PCAP.BlockSize = min(cfg.PCAP.BlockSize, kept.PCAP.BlockSize)
			cfg.PCAP.MaxSize = max(cfg.PCAP.MaxSize, kept.PCAP.MaxSize)
		}
		cfg.PCAP.MaxSize = max(cfg.PCAP.MaxSize, cfg.PCAP.BlockSize*ByteSize(cfg.Capture.Cores))
	}
	if sameDir(kept.Files.Dir, cfg.Files.Dir) {
		cfg.Files.MaxSize = max(cfg.Files.MaxSize, kept.Files.MaxSize)
	}
	return cfg
}

// sameDir reports whether two paths, however spelled, name one directory.
func sameDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}
	bi, err := os.Stat(b)
	return err == nil && os.SameFile(ai, bi)
}

// rollbackStart returns the next configuration to try after the node could not
// capture with the current one, or false when none is left. It gives up on any
// other failure, such as ClickHouse being down: an earlier configuration does
// not repair that, and could end up running once it is over.
func (m *managed) rollbackStart(openErr error) (Config, bool) {
	var capErr *captureStartError
	if m.latest.Version == 0 || !errors.As(openErr, &capErr) {
		return Config{}, false
	}
	if m.latestErr == nil {
		m.latestErr = openErr
	}
	m.failed = append(m.failed, m.run)
	next, ok := m.nextFallback()
	if !ok {
		return Config{}, false
	}
	m.agent.Starting(m.latest, m.boot, m.latestErr)
	if next.Log != m.run.Log {
		if log, err := newLogger(next.Log); err == nil {
			slog.SetDefault(log)
		}
	}
	m.run = next
	return next, true
}

// opened records that the node opened with the current configuration, before
// it stores anything.
func (m *managed) opened() {
	m.agent.Started(m.boot)
	if err := m.agent.SaveRetention(m.run.ClickHouse.Database, m.run.ClickHouse.TTLDays); err != nil {
		slog.Error("clickhouse.ttl_days not recorded", "database", m.run.ClickHouse.Database, "err", err)
	}
}

// overlay decodes the managed YAML over base, like the file over defaults.
func overlay(base Config, mc agent.ManagedConfig) (Config, error) {
	return overlayFor(base, mc, base.Capture.Interface)
}

func overlayFor(base Config, mc agent.ManagedConfig, refIfaces ...string) (Config, error) {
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
	// Check capture.interface whenever the managed config changes it
	// relative to any reference interface so an invalid or down NIC cannot
	// replace a working one; leave an unchanged interface alone so
	// unrelated changes can still apply.
	if interfaceChanged(c.Capture.Interface, refIfaces) {
		if err := checkInterface(c.Capture.Interface); err != nil {
			return base, err
		}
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

func interfaceChanged(iface string, refs []string) bool {
	for _, ref := range refs {
		if ref != "" && iface != ref {
			return true
		}
	}
	return false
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
	refs := []string{m.run.Capture.Interface}
	if m.agent != nil {
		for _, cand := range []agent.ManagedConfig{m.agent.LastApplied(), m.agent.LastStarted()} {
			if cand.Version == 0 {
				continue
			}
			if prev, prevErr := overlay(m.base, cand); prevErr == nil {
				refs = append(refs, prev.Capture.Interface)
			}
		}
	}
	next, err := overlayFor(m.base, mc, refs...)
	if err != nil {
		return nil, err
	}
	for _, k := range diff(m.run, next) {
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
