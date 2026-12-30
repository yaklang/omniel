// Command omniel-manager manages a fleet of omniel probes: enrollment and
// mTLS, heartbeats, versioned configuration, PCAP retrieval proxied to the
// probe holding the packets, and the web UI over every probe's logs.
//
//	omniel-manager -config /etc/omniel/omniel-manager.yaml
//
// See deploy/omniel-manager.example.yaml. OMNIEL_ENROLL_TOKEN,
// OMNIEL_CLICKHOUSE_PASSWORD and OMNIEL_ADMIN_PASSWORD override the file.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/auth"
	"github.com/yaklang/omniel/internal/intel"
	"github.com/yaklang/omniel/internal/manager"
	"github.com/yaklang/omniel/internal/platform"
	"github.com/yaklang/omniel/web"
)

type Config struct {
	Listen       string        `yaml:"listen"`
	AgentListen  string        `yaml:"agent_listen"`
	TLSNames     []string      `yaml:"tls_names"`
	StateDir     string        `yaml:"state_dir"`
	EnrollToken  string        `yaml:"enroll_token"`
	OfflineAfter time.Duration `yaml:"offline_after"`
	ClickHouse   struct {
		HTTP        string `yaml:"http"`
		Username    string `yaml:"username"`
		Password    string `yaml:"password"`
		Database    string `yaml:"database"`
		ProbePrefix string `yaml:"probe_prefix"`
	} `yaml:"clickhouse"`
	// Auth guards the admin API and web UI; dir defaults to state_dir/auth.
	Auth auth.Config `yaml:"auth"`
	Log  struct {
		Level  string `yaml:"level"`
		Format string `yaml:"format"`
	} `yaml:"log"`
}

func main() {
	cfg, err := parseArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "omniel-manager:", err)
		os.Exit(2)
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.Log.Level)); err != nil {
		fmt.Fprintln(os.Stderr, "omniel-manager: log.level:", err)
		os.Exit(2)
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Log.Format == "json" {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, opts)))
	} else {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, opts)))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		slog.Error("omniel-manager failed", "err", err)
		os.Exit(1)
	}
}

func parseArgs(args []string) (Config, error) {
	var cfg Config
	cfg.Listen, cfg.AgentListen, cfg.StateDir = "127.0.0.1:8090", ":8443", "/var/lib/omniel-manager"
	cfg.Log.Level, cfg.Log.Format = "info", "text"
	cfg.Auth = auth.DefaultConfig()
	cfg.Auth.Dir = ""
	if h, err := os.Hostname(); err == nil {
		cfg.TLSNames = []string{h, "localhost", "127.0.0.1"}
	}
	fs := flag.NewFlagSet("omniel-manager", flag.ContinueOnError)
	path := fs.String("config", "", "YAML configuration file; the flags below override it")
	listen := fs.String("listen", "", "admin API and web UI address (listen)")
	agentListen := fs.String("agent-listen", "", "probe mTLS endpoint address (agent_listen)")
	stateDir := fs.String("state-dir", "", "CA and state directory (state_dir)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	if *path != "" {
		f, err := os.Open(*path)
		if err != nil {
			return cfg, err
		}
		dec := yaml.NewDecoder(f)
		dec.KnownFields(true)
		err = dec.Decode(&cfg)
		f.Close()
		if err != nil && err != io.EOF {
			return cfg, fmt.Errorf("%s: %w", *path, err)
		}
	}
	for flagVal, dst := range map[*string]*string{listen: &cfg.Listen, agentListen: &cfg.AgentListen, stateDir: &cfg.StateDir} {
		if *flagVal != "" {
			*dst = *flagVal
		}
	}
	if v, ok := os.LookupEnv("OMNIEL_ENROLL_TOKEN"); ok {
		cfg.EnrollToken = v
	}
	if v, ok := os.LookupEnv("OMNIEL_CLICKHOUSE_PASSWORD"); ok {
		cfg.ClickHouse.Password = v
	}
	if v, ok := os.LookupEnv("OMNIEL_ADMIN_PASSWORD"); ok {
		cfg.Auth.InitialAdminPassword = v
	}
	if cfg.Auth.Dir == "" {
		cfg.Auth.Dir = filepath.Join(cfg.StateDir, "auth")
	}
	return cfg, nil
}

func run(ctx context.Context, cfg Config) error {
	chc := manager.ClickHouseConfig(cfg.ClickHouse)
	if err := chc.Validate(); err != nil {
		return err
	}
	m, err := manager.New(manager.Config{
		StateDir: cfg.StateDir, EnrollToken: cfg.EnrollToken, TLSNames: cfg.TLSNames, AgentListen: cfg.AgentListen,
		OfflineAfter: cfg.OfflineAfter, ClickHouse: chc,
	})
	if err != nil {
		return err
	}
	tlsCfg, err := m.AgentTLS()
	if err != nil {
		return err
	}
	store, err := m.Fleet().Store()
	if err != nil {
		return err
	}
	guard, err := auth.Open(cfg.Auth)
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	defer guard.Close()
	adminLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	adminLn = guard.Listener(adminLn)
	agentLn, err := net.Listen("tcp", cfg.AgentListen)
	if err != nil {
		adminLn.Close()
		return fmt.Errorf("agent_listen: %w", err)
	}

	webFS, err := web.DistFS()
	if err != nil {
		slog.Warn("web UI unavailable", "err", err)
		webFS = nil
	}
	mux := http.NewServeMux()
	m.RegisterAdmin(mux)
	// Flows, logs, alerts and PCAP over the whole fleet: the sensor API on
	// the federated tables, PCAPs fetched from the probe that holds them.
	mux.Handle("/", api.NewServer(api.ServerConfig{Store: store, PCAP: m, Stats: m, WebFS: webFS, BackendName: "manager", Assets: store.AssetHandler()}))
	version := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		version = info.Main.Version
	}
	link := platform.New(cfg.Auth.Dir, version, cfg.Auth.TLS != auth.TLSOff, store, new(intel.Engine).AttachPlatform(), m.PublishIndicators)
	link.ProbeAlertsUntil = m.ProbeAlertsUntil
	admin := newAdminServer(link.Handler(guard, mux))
	agents := &http.Server{Handler: m.AgentHandler(), TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)
	go func() { errc <- fmt.Errorf("admin: %w", admin.Serve(adminLn)) }()
	go func() { errc <- fmt.Errorf("agent endpoint: %w", agents.ServeTLS(agentLn, "", "")) }()
	go m.Run(ctx)
	linkDone := make(chan struct{})
	go func() { defer close(linkDone); link.Run(ctx) }()
	defer func() { cancel(); <-linkDone }()
	slog.Info("omniel-manager started", "listen", adminLn.Addr().String(), "agent_listen", agentLn.Addr().String(),
		"tls_names", cfg.TLSNames, "ca_sha256", m.CAFingerprint(), "clickhouse", chc.HTTP, "fleet_database", m.Fleet().Database)

	var first error
	select {
	case <-ctx.Done():
	case first = <-errc:
	}
	shut, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	admin.Shutdown(shut)
	agents.Shutdown(shut)
	slog.Info("omniel-manager stopped")
	return first
}

func newAdminServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}
