// Command omniel-e2e runs omniel end to end on one host and checks it
// through its API, the way an operator would see it.
//
//	go build -o bin/ ./cmd/omniel ./cmd/omniel-manager ./cmd/omniel-e2e
//	sudo bin/omniel-e2e -bin bin
//
// It starts a ClickHouse container, creates a veth pair, writes a sample
// pcap (DNS, HTTP, TLS, SSH, FTP, Modbus, IEC 104, PostgreSQL, ICMP; see
// traffic.go) and then runs two scenarios:
//
//   - standalone: omniel from deploy/omniel.example.yaml with only the
//     host-specific keys changed (HTTPS and login on), the sample replayed
//     with tcpreplay, then logins and roles, live overview, flows, protocol
//     tables, built-in rule, intel and Suricata alerts, webhook
//     notifications, assets, PCAP retrieval and the audit log;
//   - managed: omniel-manager and one enrolled probe, cross-probe queries,
//     PCAP retrieval through the manager and a configuration change that
//     the probe applies without restart.
//
// Everything it creates (container with its volumes, veth, the work
// directory) is removed at the end unless -keep is given. Needs root for
// the veth, tcpreplay and AF_PACKET, and docker.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type options struct {
	bin      string
	example  string
	dir      string
	name     string
	image    string
	portBase int
	veth     string
	fanout   int
	keep     bool
}

func main() {
	var o options
	flag.StringVar(&o.bin, "bin", "bin", "directory holding the omniel and omniel-manager binaries")
	flag.StringVar(&o.example, "example", "deploy/omniel.example.yaml", "probe configuration the runs start from")
	flag.StringVar(&o.dir, "dir", "/tmp/omniel-e2e", "new work directory: configs, logs, PCAP stores, sample")
	flag.StringVar(&o.name, "name", "omniel-e2e", "docker container name prefix")
	flag.StringVar(&o.image, "image", "clickhouse/clickhouse-server:24.8", "ClickHouse image")
	flag.IntVar(&o.portBase, "ports", 37000, "first of 10 consecutive loopback ports to use")
	flag.StringVar(&o.veth, "veth", "ome2ea:ome2eb", "veth pair A:B to create; replay on A, capture on B")
	flag.IntVar(&o.fanout, "fanout", 28599, "AF_PACKET fanout ID of the probes")
	flag.BoolVar(&o.keep, "keep", false, "keep the container, veth and work directory for inspection")
	flag.Parse()
	if flag.NArg() > 0 || !strings.Contains(o.veth, ":") {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	start := time.Now()
	failed, issues, err := run(ctx, o)
	if len(issues) > 0 {
		fmt.Printf("\n%d known issues:\n  %s\n", len(issues), strings.Join(issues, "\n  "))
	}
	switch {
	case err != nil:
		fmt.Fprintln(os.Stderr, "omniel-e2e:", err)
		os.Exit(1)
	case len(failed) > 0:
		fmt.Printf("\n%d checks failed after %s:\n  %s\n", len(failed), time.Since(start).Round(time.Second), strings.Join(failed, "\n  "))
		os.Exit(1)
	}
	fmt.Printf("\nall checks passed in %s\n", time.Since(start).Round(time.Second))
}

func run(ctx context.Context, o options) (failed, issues []string, err error) {
	for _, b := range []string{"omniel", "omniel-manager"} {
		if _, err := os.Stat(filepath.Join(o.bin, b)); err != nil {
			return nil, nil, fmt.Errorf("-bin: %w", err)
		}
	}
	if err := os.Mkdir(o.dir, 0o755); err != nil {
		return nil, nil, fmt.Errorf("-dir: %w", err)
	}
	e := &env{o: o, s: &suite{}}
	defer func() {
		err = errors.Join(err, e.cleanup())
		failed, issues = e.s.failed, e.s.issues
	}()
	e.onCleanup(false, func() error { return os.RemoveAll(o.dir) })
	if err := e.setup(ctx); err != nil {
		return nil, nil, err
	}
	e.standalone(ctx)
	if ctx.Err() == nil {
		e.managed(ctx)
	}
	return nil, nil, ctx.Err()
}
