package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

const (
	captureCores = 2
	idleTimeout  = 8 * time.Second // flows of the sample close this long after the replay
	eveSID       = 9990001
	eveSignature = "OMNIEL E2E Suricata test alert"
)

// sensorConfig is what the e2e changes in the example configuration: the
// host-specific keys, short timeouts and the optional sections it tests.
func (e *env) sensorConfig(sub string, api int) map[string]any {
	return map[string]any{
		"capture": map[string]any{
			"interface": e.vethB(), "cores": captureCores, "fanout_id": e.o.fanout, "ring_blocks": 8,
			"tcp_idle_timeout": idleTimeout.String(), "other_idle_timeout": idleTimeout.String(),
		},
		"pcap":       map[string]any{"dir": e.path(sub + "/pcap"), "max_size": "256MiB", "block_size": "16MiB"},
		"clickhouse": map[string]any{"addr": []string{e.addr(portCHNative)}, "http": "http://" + e.addr(portCHHTTP)},
		"detect":     map[string]any{"eve": e.path(sub + "/eve.json"), "eve_checkpoint": e.path(sub + "/eve.pos")},
		"api":        map[string]any{"listen": e.addr(api)},
		"notify": map[string]any{"channels": []any{
			map[string]any{"name": "e2e", "type": "webhook", "url": "http://" + e.addr(portHook) + "/hook"},
		}},
		"intel":  []any{map[string]any{"name": "e2e", "path": e.path("intel.csv"), "format": "csv", "interval": "1m"}},
		"auth":   map[string]any{"dir": e.path(sub + "/auth"), "initial_admin_password": e.adminPW},
		"assets": map[string]any{"flush_interval": "2s"},
	}
}

// writeEve writes one Suricata alert on the sample's HTTP flow, as
// Suricata would have logged it.
func (e *env) writeEve(path string) error {
	f := e.flow("http basic auth")
	line, err := json.Marshal(map[string]any{
		"timestamp": time.Now().UTC().Format("2006-01-02T15:04:05.000000-0700"), "event_type": "alert",
		"src_ip": f.cli.ip.String(), "src_port": f.cli.port, "dest_ip": f.srv.ip.String(), "dest_port": f.srv.port,
		"proto": "TCP", "app_proto": "http",
		"alert": map[string]any{"action": "allowed", "signature_id": eveSID, "signature": eveSignature, "category": "Misc activity", "severity": 2},
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(line, '\n'), 0o644)
}

func (e *env) flow(name string) sampleFlow {
	for _, f := range e.flows {
		if f.name == name {
			return f
		}
	}
	panic("no sample flow " + name)
}

// match finds the stored flow of f in either orientation.
func match(f sampleFlow, items []flow) (flow, bool) {
	for _, it := range items {
		a := it.SrcIP == f.cli.ip.String() && it.DstIP == f.srv.ip.String() && it.SrcPort == f.cli.port && it.DstPort == f.srv.port
		b := it.SrcIP == f.srv.ip.String() && it.DstIP == f.cli.ip.String() && it.SrcPort == f.srv.port && it.DstPort == f.cli.port
		if f.transport == "icmp" { // ports hold the ICMP type and code
			a = it.SrcIP == f.cli.ip.String() && it.DstIP == f.srv.ip.String()
		}
		if it.Transport == f.transport && (a || b) {
			return it, true
		}
	}
	return flow{}, false
}

func (e *env) standalone(ctx context.Context) {
	s := e.s
	s.phase = "standalone"
	fail := func(what string, err error) { s.check(what, err) }
	if err := os.WriteFile(e.path("intel.csv"), []byte(intelCSV), 0o644); err != nil {
		fail("intel feed", err)
		return
	}
	if err := e.writeEve(e.path("standalone/eve.json")); err != nil {
		fail("eve.json", err)
		return
	}
	cfg, err := e.probeConfig("omniel.yaml", e.sensorConfig("standalone", portAPI))
	if err != nil {
		fail("config", err)
		return
	}
	om, err := e.start("omniel", e.o.bin+"/omniel", "-config", cfg)
	if err != nil {
		fail("start omniel", err)
		return
	}
	base := "https://" + e.addr(portAPI)
	anon := newClient(base)
	if !s.check("API up over HTTPS, login required", eventually(ctx, 30*time.Second, func() error {
		if err := om.running(); err != nil {
			return err
		}
		return anon.call("GET", "/api/v1/overview", nil, 401, nil)
	})) {
		return
	}
	users := e.checkAuth(ctx, base)
	if users == nil {
		return
	}
	if !s.check("tcpreplay sample", e.replay(ctx)) {
		return
	}
	e.checkData(ctx, users, om)
	e.checkAudit(users["admin"])
	s.check("omniel stops cleanly on SIGTERM", errors.Join(om.stop(30*time.Second), logErrors(om.log)))
}

// checkAuth logs in as admin, creates a viewer and an analyst and checks
// what each role may do. It returns the logged-in clients by role.
func (e *env) checkAuth(ctx context.Context, base string) map[string]*client {
	s := e.s
	admin := newClient(base)
	s.check("wrong password rejected", admin.call("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "not-the-password"}, 401, nil))
	if !s.check("admin login", admin.login("admin", e.adminPW)) {
		return nil
	}
	users := map[string]*client{"admin": admin}
	for _, role := range []string{"viewer", "analyst"} {
		name, pw := "e2e_"+role, "E2e-"+randHex(8)
		err := admin.call("POST", "/api/v1/auth/users", map[string]string{"name": name, "role": role, "password": pw}, 201, nil)
		c := newClient(base)
		if err == nil {
			err = c.login(name, pw)
		}
		if !s.check("create and log in "+role, err) {
			return nil
		}
		users[role] = c
	}
	type perm struct {
		method, path           string
		viewer, analyst, admin int
	}
	var errs []error
	for _, p := range []perm{
		{"GET", "/api/v1/overview", 200, 200, 200},
		{"GET", "/api/v1/alerts", 200, 200, 200},
		{"GET", "/api/v1/flows", 403, 200, 200},
		{"GET", "/api/v1/protocols", 403, 200, 200},
		{"GET", "/api/v1/assets", 403, 200, 200},
		{"GET", "/api/v1/auth/users", 403, 403, 200},
		{"GET", "/api/v1/auth/audit", 403, 403, 200},
	} {
		for role, want := range map[string]int{"viewer": p.viewer, "analyst": p.analyst, "admin": p.admin} {
			if err := users[role].call(p.method, p.path, nil, want, nil); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", role, err))
			}
		}
	}
	s.check("role permissions", errors.Join(errs...))

	noCSRF := *users["analyst"]
	noCSRF.csrf = false
	s.check("session POST without X-Requested-With refused", noCSRF.call("POST", "/api/v1/auth/tokens", map[string]any{"name": "x"}, 403, nil))
	var tok struct {
		Token string `json:"token"`
	}
	err := users["analyst"].call("POST", "/api/v1/auth/tokens", map[string]any{"name": "e2e", "expires_days": 1}, 201, &tok)
	if err == nil {
		bearer := newClient(base)
		bearer.token, bearer.csrf = tok.Token, false
		err = errors.Join(bearer.call("GET", "/api/v1/flows", nil, 200, nil), bearer.call("GET", "/api/v1/auth/users", nil, 403, nil))
	}
	s.check("API token carries its owner's role", err)
	return users
}

// checkData checks everything the replayed sample should have produced.
func (e *env) checkData(ctx context.Context, users map[string]*client, om *proc) {
	s, analyst, viewer := e.s, users["analyst"], users["viewer"]
	var ov overview
	s.check("overview: live active flows", eventually(ctx, 10*time.Second, func() error {
		if err := viewer.get("/api/v1/overview", &ov); err != nil {
			return err
		}
		if ov.Metrics.ActiveFlows == 0 || ov.Metrics.CaptureCores != captureCores {
			return fmt.Errorf("active_flows %d, capture_cores %d", ov.Metrics.ActiveFlows, ov.Metrics.CaptureCores)
		}
		return nil
	}))

	stored, err := e.settle(ctx, analyst)
	s.check(fmt.Sprintf("flows: all %d sample flows stored", len(e.flows)), err)
	var errs []error
	for _, f := range e.flows {
		if got, ok := match(f, stored); ok && got.TotalPackets != uint64(f.packets) {
			errs = append(errs, fmt.Errorf("%s: %d packets, want %d", f.name, got.TotalPackets, f.packets))
		}
	}
	s.check("flows: packet counts match the sample", errors.Join(errs...))
	errs = nil
	for name, proto := range map[string]string{"http basic auth": "http", "tls": "tls", "ssh": "ssh", "dns " + webHost: "dns", "modbus": "modbus"} {
		if got, ok := match(e.flow(name), stored); ok && !strings.Contains(got.ApplicationProtocol, proto) {
			errs = append(errs, fmt.Errorf("%s: application_protocol %q, want %s", name, got.ApplicationProtocol, proto))
		}
	}
	s.check("flows: application protocols", errors.Join(errs...))

	s.check("protocol tables have rows", eventually(ctx, 20*time.Second, func() error {
		var errs []error
		for _, t := range wantTables {
			var p page[json.RawMessage]
			if err := analyst.get("/api/v1/protocols?page_size=1&protocol="+t, &p); err != nil {
				return err
			}
			if p.Total == 0 {
				errs = append(errs, fmt.Errorf("%s: no rows", t))
			}
		}
		return errors.Join(errs...)
	}))

	s.check("alerts: built-in rules, intel and Suricata", eventually(ctx, 20*time.Second, func() error {
		return e.wantAlerts(viewer)
	}))
	httpFlow, _ := match(e.flow("http basic auth"), stored)
	var detail struct {
		Protocols []json.RawMessage `json:"protocols"`
		Alerts    []alert           `json:"alerts"`
	}
	err = analyst.get("/api/v1/flows/detail?community_id="+url.QueryEscape(httpFlow.CommunityID), &detail)
	if err == nil && (len(detail.Protocols) == 0 || !slices.ContainsFunc(detail.Alerts, func(a alert) bool { return a.SignatureID == 9100006 })) {
		err = fmt.Errorf("%d protocol logs, alerts %v", len(detail.Protocols), detail.Alerts)
	}
	s.check("flow detail joins protocol logs and alerts", err)
	s.check("overview: stored counts", eventually(ctx, 10*time.Second, func() error {
		if err := viewer.get("/api/v1/overview", &ov); err != nil {
			return err
		}
		if ov.Error != "" || ov.Metrics.AlertsTotal == 0 || len(ov.Protocols) == 0 {
			return fmt.Errorf("error %q, alerts_total %d, %d protocols", ov.Error, ov.Metrics.AlertsTotal, len(ov.Protocols))
		}
		return nil
	}))

	s.check("webhook notifications", eventually(ctx, 15*time.Second, e.wantNotifications))
	s.check("asset inventory", eventually(ctx, 20*time.Second, func() error { return e.wantAssets(analyst) }))

	s.check("PCAP: viewer may not download", viewer.call("GET", "/api/v1/flows/pcap?community_id="+url.QueryEscape(httpFlow.CommunityID), nil, 403, nil))
	s.check("PCAP: flow retrieval", e.checkPCAP(analyst, e.flow("http basic auth"), httpFlow))
}

// settle waits until every sample flow is stored. shark closes idle UDP
// and ICMP flows only when a later datagram reaches the same analyzer, so
// on a quiet link they stay open; if they are still open after the idle
// timeout this is reported as a known issue and the flows are ticked
// closed.
func (e *env) settle(ctx context.Context, c *client) ([]flow, error) {
	items, err := e.waitFlows(ctx, c, idleTimeout+10*time.Second)
	e.s.known("idle UDP/ICMP flows close without further traffic", err,
		"shark pcaputil expires datagram flows only when the next datagram arrives on the same core")
	if err == nil {
		return items, nil
	}
	err = e.ticking(ctx, 30*time.Second, func() (err error) {
		items, err = e.waitFlows(ctx, c, 0)
		return err
	})
	return items, err
}

// ticking replays tick.pcap, which moves every core's packet clock on,
// until check passes. Ticks repeat because the capture clock is the
// system's wall clock, which may step (WSL2 resyncs it now and then).
func (e *env) ticking(ctx context.Context, timeout time.Duration, check func() error) error {
	return eventually(ctx, timeout, func() error {
		if check() == nil {
			return nil
		}
		if err := e.replayFile(ctx, e.tick); err != nil {
			return err
		}
		time.Sleep(time.Second) // closed flows reach ClickHouse after a flush
		return check()
	})
}

// waitFlows waits until every sample flow is in the flow list.
func (e *env) waitFlows(ctx context.Context, c *client, timeout time.Duration) ([]flow, error) {
	var items []flow
	err := eventually(ctx, timeout, func() error {
		var p page[flow]
		if err := c.get("/api/v1/flows?page_size=200", &p); err != nil {
			return err
		}
		items = p.Items
		var missing []string
		for _, f := range e.flows {
			if _, ok := match(f, items); !ok {
				missing = append(missing, f.name)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("%d of %d stored, missing %s", len(e.flows)-len(missing), len(e.flows), strings.Join(missing, ", "))
		}
		return nil
	})
	return items, err
}

func (e *env) wantAlerts(c *client) error {
	var p page[alert]
	if err := c.get("/api/v1/alerts?page_size=200", &p); err != nil {
		return err
	}
	want := map[string]bool{fmt.Sprint("suricata/", eveSID): false, "intel/9200001": false, "intel/9200003": false}
	for id := range wantRules {
		want[fmt.Sprint("rule/", id)] = false
	}
	for _, a := range p.Items {
		want[fmt.Sprint(a.Source, "/", a.SignatureID)] = true
	}
	return missing(want)
}

func (e *env) wantNotifications() error {
	want := map[string]bool{fmt.Sprint("suricata/", eveSID): false, "intel/9200001": false, "intel/9200003": false}
	for id := range wantRules {
		want[fmt.Sprint("rule/", id)] = false
	}
	for _, n := range e.hook.received() {
		want[fmt.Sprint(n.Alert.Source, "/", n.Alert.SignatureID)] = true
	}
	return missing(want)
}

func missing(want map[string]bool) error {
	var miss []string
	for k, ok := range want {
		if !ok {
			miss = append(miss, k)
		}
	}
	slices.Sort(miss)
	if len(miss) > 0 {
		return fmt.Errorf("missing %s", strings.Join(miss, ", "))
	}
	return nil
}

func (e *env) wantAssets(c *client) error {
	var p page[assetView]
	if err := c.get("/api/v1/assets?page_size=200", &p); err != nil {
		return err
	}
	byIP := map[string]assetView{}
	for _, a := range p.Items {
		byIP[a.IP] = a
	}
	var errs []error
	hasService := func(ip netip.Addr, port uint16) {
		a, ok := byIP[ip.String()]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: no asset", ip))
			return
		}
		if !slices.ContainsFunc(a.Services, func(s service) bool { return s.Port == port }) {
			errs = append(errs, fmt.Errorf("%s: no service on port %d: %+v", ip, port, a.Services))
		}
	}
	hasService(webServer, 80)
	hasService(dnsServer, 53)
	hasService(sshServer, 22)
	hasService(plc, 502)
	if a := byIP[plc.String()]; len(a.ICS) == 0 || a.Device["vendor"] != plcVendor || a.Device["model"] != "PLC-9000" {
		errs = append(errs, fmt.Errorf("%s: ICS %v, device %v; want a role and %s PLC-9000 from Modbus device identification", plc, a.ICS, a.Device, plcVendor))
	}
	if a := byIP[webServer.String()]; !slices.Contains(a.MACs, mac(webServer).String()) {
		errs = append(errs, fmt.Errorf("%s: MACs %v, want %s from ARP", webServer, a.MACs, mac(webServer)))
	}
	if a := byIP[workstation.String()]; !slices.Contains(a.MACs, mac(workstation).String()) || !slices.Contains(a.Hostnames, dhcpHostname) ||
		!slices.Contains(a.Hostnames, dhcpFQDN) || a.OS != "Windows 10/11" || !slices.Equal(a.Domains, []string{"corp.example"}) {
		errs = append(errs, fmt.Errorf("%s: MACs %v, host names %v, OS %q (%s), domains %v; want %s, %s and %s, the OS and domain from DHCP",
			workstation, a.MACs, a.Hostnames, a.OS, a.OSSource, a.Domains, mac(workstation), dhcpHostname, dhcpFQDN))
	}
	if _, ok := byIP[iocAddr.String()]; ok {
		errs = append(errs, fmt.Errorf("%s is outside assets.networks but listed", iocAddr))
	}
	return errors.Join(errs...)
}

// checkPCAP downloads the flow's packets and checks they are a valid
// pcap holding exactly the sample flow's packets.
func (e *env) checkPCAP(c *client, f sampleFlow, stored flow) error {
	if stored.CommunityID == "" {
		return errors.New("flow not stored")
	}
	code, body, err := c.do("GET", "/api/v1/flows/pcap?community_id="+url.QueryEscape(stored.CommunityID), nil)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("status %d: %s", code, body[:min(len(body), 200)])
	}
	return validPCAP(body, f)
}

func validPCAP(body []byte, f sampleFlow) error {
	r, err := pcapgo.NewReader(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("not a pcap: %w", err)
	}
	n := 0
	for {
		data, _, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("packet %d: %w", n+1, err)
		}
		n++
		pkt := gopacket.NewPacket(data, r.LinkType(), gopacket.NoCopy)
		ip, _ := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp, _ := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
		if ip == nil || tcp == nil {
			return fmt.Errorf("packet %d is not TCP/IPv4", n)
		}
		ports := [2]uint16{uint16(tcp.SrcPort), uint16(tcp.DstPort)}
		if ports != [2]uint16{f.cli.port, f.srv.port} && ports != [2]uint16{f.srv.port, f.cli.port} {
			return fmt.Errorf("packet %d belongs to ports %v", n, ports)
		}
	}
	if n != f.packets {
		return fmt.Errorf("%d packets, want %d", n, f.packets)
	}
	return nil
}

func (e *env) checkAudit(admin *client) {
	var events []auditEvent
	err := admin.get("/api/v1/auth/audit?limit=2000", &events)
	if err == nil {
		want := map[string]bool{"login": false, "login_failed": false, "user_create": false, "token_create": false,
			"query": false, "access_denied": false, "pcap_download/e2e_analyst": false}
		for _, ev := range events {
			want[ev.Action] = true
			want[ev.Action+"/"+ev.User] = true
		}
		err = missing(want)
	}
	e.s.check("audit log", err)
}

// logErrors returns the ERROR lines of a text log.
func logErrors(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var bad []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "level=ERROR") {
			bad = append(bad, line)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%d errors logged: %s", len(bad), strings.Join(bad[:min(3, len(bad))], " | "))
	}
	return nil
}
