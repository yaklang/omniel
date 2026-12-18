// Command omniel captures traffic on one interface, retains every packet,
// stores connection and protocol logs in ClickHouse, runs detection and
// serves the API and web UI from a single process.
//
//	omniel -config /etc/omniel/omniel.yaml [-i eth1] [-cores 8] ...
//
// Flags override the configuration file; see deploy/omniel.example.yaml.
// OMNIEL_CLICKHOUSE_PASSWORD overrides clickhouse.password,
// OMNIEL_ADMIN_PASSWORD auth.initial_admin_password.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	cfg, err := parseArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "omniel:", err)
		os.Exit(2)
	}
	log, err := newLogger(cfg.Log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "omniel:", err)
		os.Exit(2)
	}
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		slog.Error("omniel failed", "err", err)
		os.Exit(1)
	}
	slog.Info("omniel stopped")
}

func parseArgs(args []string) (Config, error) {
	cfg := defaultConfig()
	fs := flag.NewFlagSet("omniel", flag.ContinueOnError)
	path := fs.String("config", "", "YAML configuration file; the flags below override it")
	fs.StringVar(&cfg.Capture.Interface, "i", cfg.Capture.Interface, "capture interface (capture.interface)")
	fs.IntVar(&cfg.Capture.Cores, "cores", cfg.Capture.Cores, "capture cores (capture.cores)")
	fs.IntVar(&cfg.Capture.MaxTCPFlows, "max-tcp-flows", cfg.Capture.MaxTCPFlows, "TCP flows tracked across all cores (capture.max_tcp_flows)")
	fs.IntVar(&cfg.Capture.MaxFlows, "max-other-flows", cfg.Capture.MaxFlows, "UDP/ICMP/other flows tracked across all cores (capture.max_other_flows)")
	fs.StringVar(&cfg.PCAP.Dir, "pcap-dir", cfg.PCAP.Dir, "PCAP retention directory (pcap.dir)")
	fs.Var(&cfg.PCAP.MaxSize, "pcap-max", "PCAP retention size, e.g. 2TiB (pcap.max_size)")
	fs.Var((*addrList)(&cfg.ClickHouse.Addr), "clickhouse", "ClickHouse native addresses, comma-separated (clickhouse.addr)")
	fs.StringVar(&cfg.ClickHouse.HTTP, "clickhouse-http", cfg.ClickHouse.HTTP, "ClickHouse HTTP endpoint for queries (clickhouse.http)")
	fs.IntVar(&cfg.ClickHouse.TTLDays, "ttl-days", cfg.ClickHouse.TTLDays, "log retention in days, 0 keeps forever (clickhouse.ttl_days)")
	fs.StringVar(&cfg.Detect.Eve, "eve", cfg.Detect.Eve, "Suricata eve.json to follow, empty disables (detect.eve)")
	fs.StringVar(&cfg.API.Listen, "listen", cfg.API.Listen, "API and web UI address (api.listen)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	// Flags are bound to cfg; replay them after the file so they win.
	set := map[string]string{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = f.Value.String() })
	if *path != "" {
		if err := cfg.load(*path); err != nil {
			return cfg, err
		}
	}
	for name, v := range set {
		fs.Set(name, v)
	}
	if pw, ok := os.LookupEnv("OMNIEL_CLICKHOUSE_PASSWORD"); ok {
		cfg.ClickHouse.Password = pw
	}
	if pw, ok := os.LookupEnv("OMNIEL_ADMIN_PASSWORD"); ok {
		cfg.Auth.InitialAdminPassword = pw
	}
	return cfg, cfg.validate()
}

func (c LogConfig) parseLevel() (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.Level)); err != nil {
		return 0, fmt.Errorf("log.level: %w", err)
	}
	if c.Format != "" && c.Format != "text" && c.Format != "json" {
		return 0, fmt.Errorf("log.format %q: want text or json", c.Format)
	}
	return level, nil
}

func newLogger(c LogConfig) (*slog.Logger, error) {
	level, err := c.parseLevel()
	if err != nil {
		return nil, err
	}
	logLevel.Set(level)
	opts := &slog.HandlerOptions{Level: &logLevel}
	if c.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
}
