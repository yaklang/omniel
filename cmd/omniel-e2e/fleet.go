package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"
)

const probeName = "e2e_probe"

type probeView struct {
	Name           string `json:"name"`
	Status         string `json:"status"`
	Database       string `json:"database"`
	DesiredVersion uint64 `json:"desired_version"`
	Heartbeat      *struct {
		Interface string `json:"interface"`
		Config    struct {
			Version        uint64   `json:"version"`
			PendingRestart []string `json:"pending_restart"`
			Error          string   `json:"error"`
		} `json:"config"`
		ClickHouse struct {
			OK   bool   `json:"ok"`
			Rows uint64 `json:"rows"`
		} `json:"clickhouse"`
	} `json:"heartbeat"`
}

// managed runs omniel-manager with one enrolled probe: cross-probe queries,
// PCAP retrieval through the manager and a hot configuration change.
func (e *env) managed(ctx context.Context) {
	s := e.s
	s.phase = "managed"
	token := randHex(16)
	mcfg, err := e.writeYAML("manager.yaml", map[string]any{
		"listen": e.addr(portManager), "agent_listen": e.addr(portManagerAgent), "tls_names": []string{"127.0.0.1"},
		"state_dir": e.path("manager"), "enroll_token": token,
		"clickhouse": map[string]any{"http": "http://" + e.addr(portCHHTTP)},
		"auth":       map[string]any{"initial_admin_password": e.adminPW},
	})
	if !s.check("manager config", err) {
		return
	}
	mgr, err := e.start("omniel-manager", e.o.bin+"/omniel-manager", "-config", mcfg)
	if !s.check("start omniel-manager", err) {
		return
	}
	admin := newClient("https://" + e.addr(portManager))
	if !s.check("manager up, admin login", eventually(ctx, 30*time.Second, func() error {
		if err := mgr.running(); err != nil {
			return err
		}
		return admin.login("admin", e.adminPW)
	})) {
		return
	}
	var info struct {
		CA string `json:"ca_sha256"`
	}
	if !s.check("fleet info", admin.get("/api/v1/fleet/info", &info)) {
		return
	}

	over := e.sensorConfig("probe", portProbeAPI)
	over["manager"] = map[string]any{"url": "https://" + e.addr(portManagerAgent), "name": probeName, "token": token,
		"ca_sha256": info.CA, "state_dir": e.path("probe/agent"), "heartbeat": "2s"}
	if err := e.writeEve(e.path("probe/eve.json")); !s.check("probe eve.json", err) {
		return
	}
	pcfg, err := e.probeConfig("probe.yaml", over)
	if !s.check("probe config", err) {
		return
	}
	probe, err := e.start("probe", e.o.bin+"/omniel", "-config", pcfg)
	if !s.check("start probe", err) {
		return
	}
	var pv probeView
	if !s.check("probe enrolled and online", eventually(ctx, 30*time.Second, func() error {
		if err := probe.running(); err != nil {
			return err
		}
		if err := admin.get("/api/v1/fleet/probes/"+probeName, &pv); err != nil {
			return err
		}
		if pv.Status != "online" || pv.Heartbeat == nil || pv.Heartbeat.Config.Version != pv.DesiredVersion || !pv.Heartbeat.ClickHouse.OK {
			return fmt.Errorf("status %s, desired %d, heartbeat %+v", pv.Status, pv.DesiredVersion, pv.Heartbeat)
		}
		return nil
	})) {
		return
	}
	if !s.check("tcpreplay sample", e.replay(ctx)) {
		return
	}
	stored, err := e.settle(ctx, admin)
	s.check("cross-probe flow query", err)
	s.check("cross-probe protocols and alerts", eventually(ctx, 20*time.Second, func() error {
		var p page[struct {
			Protocol string `json:"protocol"`
		}]
		if err := admin.get("/api/v1/protocols?page_size=1&protocol=dns", &p); err != nil {
			return err
		}
		if p.Total == 0 {
			return errors.New("no dns rows")
		}
		return e.wantAlerts(admin)
	}))
	var ov overview
	err = admin.get("/api/v1/overview", &ov)
	if err == nil && (ov.Error != "" || ov.Metrics.TotalFlows == 0 && ov.Metrics.AlertsTotal == 0) {
		err = fmt.Errorf("overview %+v", ov)
	}
	s.check("fleet overview", err)
	f := e.flow("http basic auth")
	httpFlow, _ := match(f, stored)
	s.check("PCAP retrieval through the manager", e.checkPCAP(admin, f, httpFlow))

	e.checkHotReload(ctx, admin)
	s.check("probe stops cleanly", errors.Join(probe.stop(30*time.Second), logErrors(probe.log)))
	s.check("manager stops cleanly", errors.Join(mgr.stop(15*time.Second), logErrors(mgr.log)))
}

// checkHotReload pushes a global configuration with a capture filter that
// drops the TLS flow on the odd port and a key that needs a restart, then
// replays the sample again: every flow but the filtered one doubles.
func (e *env) checkHotReload(ctx context.Context, admin *client) {
	s := e.s
	doc := fmt.Sprintf("capture:\n  bpf: \"not port %d\"\n  ring_blocks: 4\nlog:\n  level: debug\n", oddPort)
	if !s.check("save global configuration", admin.call("PUT", "/api/v1/fleet/config/global", map[string]string{"yaml": doc, "note": "e2e"}, 200, nil)) {
		return
	}
	var pv probeView
	if !s.check("probe applies it without restart", eventually(ctx, 20*time.Second, func() error {
		if err := admin.get("/api/v1/fleet/probes/"+probeName, &pv); err != nil {
			return err
		}
		hb := pv.Heartbeat
		if hb == nil || hb.Config.Version != pv.DesiredVersion || hb.Config.Error != "" || !slices.Equal(hb.Config.PendingRestart, []string{"capture.ring_blocks"}) {
			return fmt.Errorf("desired %d, heartbeat %+v", pv.DesiredVersion, hb)
		}
		return nil
	})) {
		return
	}
	if !s.check("tcpreplay sample again", e.replay(ctx)) {
		return
	}
	count := func(f sampleFlow) (int, error) {
		var p page[flow]
		err := admin.get(fmt.Sprintf("/api/v1/flows?page_size=10&port=%d&ip=%s", f.cli.port, url.QueryEscape(f.cli.ip.String())), &p)
		return p.Total, err
	}
	// The UDP flows of this replay close on ticks too; see settle.
	err := e.ticking(ctx, idleTimeout+30*time.Second, func() error {
		var errs []error
		for _, f := range e.flows {
			if f.transport == "icmp" {
				continue // no port to filter on
			}
			want := 2
			if f.srv.port == oddPort {
				want = 1
			}
			n, err := count(f)
			if err != nil {
				return err
			}
			if n != want {
				errs = append(errs, fmt.Errorf("%s: %d flows, want %d", f.name, n, want))
			}
		}
		return errors.Join(errs...)
	})
	s.check("capture filter in effect", err)
}
