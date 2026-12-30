package main

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/asset"
	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/intel"
	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/omniel/internal/schema"
)

type alertList struct {
	mu sync.Mutex
	a  []*detect.Alert
}

func (l *alertList) WriteAlert(a *detect.Alert) error {
	l.mu.Lock()
	l.a = append(l.a, a)
	l.mu.Unlock()
	return nil
}

type mapperSink struct{ m *schema.Mapper }

func (s mapperSink) WriteEvent(_ int, e *shark.Event) error        { s.m.Event(e); return nil }
func (s mapperSink) WriteFlow(_ int, f *pipeline.FlowRecord) error { s.m.Flow(f); return nil }
func (s mapperSink) Close() error                                  { s.m.Close(); return nil }

type fanout []pipeline.EventSink

func (f fanout) WriteEvent(c int, e *shark.Event) error {
	for _, s := range f {
		s.WriteEvent(c, e)
	}
	return nil
}

func (f fanout) WriteFlow(c int, r *pipeline.FlowRecord) error {
	for _, s := range f {
		s.WriteFlow(c, r)
	}
	return nil
}

func (f fanout) CloseTCPFlow(c int, closed pipeline.TCPFlowClose) {
	for _, s := range f {
		if cs, ok := s.(pipeline.TCPFlowCloseSink); ok {
			cs.CloseTCPFlow(c, closed)
		}
	}
}

func (f fanout) Close() error {
	for _, s := range f {
		s.Close()
	}
	return nil
}

// TestSample replays the generated sample through the production worker,
// the schema mapper, the built-in rules and the intel matcher: everything
// the live run checks except capture, ClickHouse and the API.
func TestSample(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.pcap")
	flows, err := writeSample(path)
	if err != nil {
		t.Fatal(err)
	}
	csv := filepath.Join(dir, "intel.csv")
	if err := os.WriteFile(csv, []byte(intelCSV), 0o644); err != nil {
		t.Fatal(err)
	}
	alerts := &alertList{}
	ti, err := intel.New([]intel.Source{{Name: "e2e", Path: csv, Format: "csv"}}, alerts)
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]int{}
	m := schema.NewMapper(func(r schema.Row) { tables[r.Table()]++ })
	assets := asset.NewCollector(asset.Config{TrustedDHCPServers: []netip.Addr{dhcpServer}})
	sink := fanout{mapperSink{m}, detect.NewEngine(alerts, detect.BuiltinRules()), ti, assets}
	w, err := capture.NewWorker(0, capture.Options{Packets: assets, Events: sink, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	for {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		w.Feed(data, ci, r.LinkType())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sink.Close()
	t.Logf("%d flows, tables %v", len(flows), tables)
	if tables["conn"] < len(flows) { // plus the DHCP datagrams
		t.Errorf("conn rows %d, want at least %d", tables["conn"], len(flows))
	}
	for _, tb := range wantTables {
		if tables[tb] == 0 {
			t.Errorf("no %s rows", tb)
		}
	}
	got := map[uint64]bool{}
	for _, a := range alerts.a {
		got[a.SignatureID] = true
		t.Logf("alert %s %d %s %s:%d -> %s:%d %s", a.Source, a.SignatureID, a.Signature, a.SrcIP, a.SrcPort, a.DstIP, a.DstPort, a.Detail)
	}
	for id, what := range wantRules {
		if !got[id] {
			t.Errorf("rule %d (%s) did not fire", id, what)
		}
	}
	for _, id := range []uint64{9200001, 9200003} {
		if !got[id] {
			t.Errorf("intel %d did not match", id)
		}
	}
	hosts, _ := assets.Drain()
	byIP := map[netip.Addr]*asset.Host{}
	for _, h := range hosts {
		byIP[h.IP] = h
	}
	if h := byIP[webServer]; h == nil || !slices.Contains(h.MACs, mac(webServer).String()) {
		t.Errorf("web server asset %+v, want the MAC from ARP", h)
	}
	if h := byIP[workstation]; h == nil || !slices.Contains(h.Hostnames, dhcpHostname) || !slices.Contains(h.Hostnames, dhcpFQDN) {
		t.Errorf("workstation asset %+v, want the DHCP host name and FQDN", h)
	}
	if h := byIP[plc]; h == nil || !slices.Contains(h.Identity, "modbus Vendor Name: "+plcVendor) {
		t.Errorf("PLC asset %+v, want the Modbus vendor name", h)
	}
	if h := byIP[bacnetRtr]; h == nil || !slices.Contains(h.ICS, "bacnet router") || len(h.Identity) != 0 {
		t.Errorf("BACnet router asset %+v, want the router role and no device identity", h)
	}
	if subs := assets.DrainSubDevices(); len(subs) != 2 {
		t.Errorf("sub-devices %+v, want devices 29 and 108 behind the BACnet router", subs)
	}
}
