package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/yaklang/shark"

	"github.com/yaklang/omniel/internal/pipeline"
)

// Set OMNIEL_CLICKHOUSE (host:port of the native protocol) to run.
func TestStoreRoundTrip(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	db := "omniel_test_assets"
	s, err := New(ctx, SinkConfig{Addr: []string{addr}, Database: db, TTLDays: 30, FlushInterval: time.Hour, Config: Config{Cores: 2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
		s.Close()
	})

	ns := t0.UnixNano()
	modbus := pipeline.FlowRecord{Transport: "tcp", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 50000, DstPort: 502,
		Packets: [2]uint64{3, 2}, Bytes: [2]uint64{300, 200}, TCPFlags: [2]uint8{tcpSYN | tcpACK, tcpSYN | tcpACK},
		ApplicationProtocol: "modbus", FirstSeenNs: ns, LastSeenNs: ns}
	s.WriteFlow(0, &modbus)
	s.WriteEvent(1, event("arp", "network", "10.0.0.2", "10.0.0.1", map[string]any{"Sender IP": "10.0.0.2", "Sender MAC": "00:00:00:00:00:02"}, nil, nil))
	s.Flush()
	// A later delta for the same keys merges with the first.
	modbus.FirstSeenNs, modbus.LastSeenNs = ns+int64(time.Hour), ns+int64(time.Hour)
	s.WriteFlow(1, &modbus)
	web := pipeline.FlowRecord{Transport: "tcp", SrcIP: "10.0.0.1", DstIP: "192.168.1.5", SrcPort: 50001, DstPort: 443,
		Packets: [2]uint64{1, 1}, TCPFlags: [2]uint8{tcpSYN, tcpSYN | tcpACK}, ApplicationProtocol: "tls", FirstSeenNs: ns, LastSeenNs: ns}
	s.WriteFlow(0, &web)
	s.WriteEvent(0, event("dhcp", "udp", "10.0.0.2:68", "10.0.0.254:67", map[string]any{"Message Type": uint8(3),
		"CHADDR": []byte{0, 0, 0, 0, 0, 2}, "Client IP": "10.0.0.2", "Hostname": []byte("plc-1")}, nil, nil))
	s.WriteEvent(1, event("s7comm", "tcp", "10.0.0.2:102", "10.0.0.1:50000", nil, map[string]any{"Userdata Type": "response", "Userdata Service": "Read SZL",
		"Order Number": "6ES7 315-2EH14-0AB0", "Manufacturer ID": uint16(0x2a)}, nil))
	s.Flush()

	h := handlerJSON[pageJSON](t, s.Store, "/api/v1/assets")
	if h.Total != 3 || len(h.Items) != 3 || h.Items[1].IP != "10.0.0.2" {
		t.Fatalf("list %+v", h)
	}
	plc := h.Items[1]
	if plc.Flows != 2 || plc.PacketsOut != 4 || !slices.Equal(plc.MACs, []string{"00:00:00:00:00:02"}) || !slices.Equal(plc.Hostnames, []string{"plc-1"}) ||
		!slices.Equal(plc.ICS, []string{"modbus server"}) || plc.FirstSeenNs != ns || plc.LastSeenNs != ns+int64(time.Hour) {
		t.Fatalf("merged %+v", plc)
	}
	if len(plc.Services) != 1 || plc.Services[0].Port != 502 || plc.Services[0].Flows != 2 || !slices.Equal(plc.Services[0].Protocols, []string{"modbus"}) {
		t.Fatalf("services %+v", plc.Services)
	}
	for query, want := range map[string][]string{
		"?net=10.0.0.0/24":          {"10.0.0.1", "10.0.0.2"},
		"?net=192.168.1.5":          {"192.168.1.5"},
		"?service=502":              {"10.0.0.2"},
		"?service=tls":              {"192.168.1.5"},
		"?ics=1":                    {"10.0.0.1", "10.0.0.2"},
		"?q=plc":                    {"10.0.0.2"},
		"?q=00:02":                  {"10.0.0.2"},
		"?q=192.168":                {"192.168.1.5"},
		"?q=6ES7":                   {"10.0.0.2"},
		"?ics=1&page=2&page_size=1": {"10.0.0.2"},
		"?page=2305843009213693953&page_size=200": nil,
	} {
		var got []string
		for _, a := range handlerJSON[pageJSON](t, s.Store, "/api/v1/assets"+query).Items {
			got = append(got, a.IP)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", query, got, want)
		}
	}
	d := handlerJSON[AssetJSON](t, s.Store, "/api/v1/assets/detail?ip=10.0.0.2")
	if d.IP != "10.0.0.2" || len(d.Services) != 1 || d.Device["vendor"] != "Siemens" || d.Device["model"] != "6ES7 315-2EH14-0AB0" ||
		len(d.Claims) != 2 || d.Claims[0].Source != "s7comm Manufacturer ID" || d.Claims[0].Evidence != "42" {
		t.Fatalf("detail %+v", d)
	}
	for _, path := range []string{"/api/v1/assets/detail?ip=10.9.9.9", "/api/v1/assets?net=x"} {
		w := httptest.NewRecorder()
		Handler(s.Store).ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusNotFound && w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

// An assets table from before the identity column gains it.
func TestStoreUpgrade(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	db := "omniel_test_assets_upgrade"
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ddl := DDL(db, 0)
	set := fmt.Sprintf("SimpleAggregateFunction(groupUniqArrayArray(%d), Array(String))", maxValues)
	old := strings.Replace(ddl[1], "  identity "+set+",\n", "", 1)
	if old == ddl[1] {
		t.Fatal("identity column not found in the DDL")
	}
	for _, stmt := range []string{"DROP DATABASE IF EXISTS " + db, ddl[0], old,
		"INSERT INTO " + db + ".assets (ip, hostnames) VALUES (toIPv6('10.0.0.9'), ['old'])"} {
		if err := conn.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	s, err := New(ctx, SinkConfig{Addr: []string{addr}, Database: db, FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.WriteEvent(0, event("enip", "udp", "10.0.0.9:44818", "10.0.0.1:50000", nil, map[string]any{"Role": "ListIdentity Response",
		"Vendor ID": uint16(1), "Product Name": "1756-ENBT/A"}, nil))
	s.Flush()
	d := handlerJSON[AssetJSON](t, s.Store, "/api/v1/assets/detail?ip=10.0.0.9")
	if !slices.Equal(d.Hostnames, []string{"old"}) || d.Device["vendor"] != "Rockwell Automation/Allen-Bradley" || d.Device["model"] != "1756-ENBT/A" {
		t.Fatalf("upgraded %+v", d)
	}
}

func handlerJSON[T any](t *testing.T, s *Store, path string) T {
	t.Helper()
	w := httptest.NewRecorder()
	Handler(s).ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	var v T
	if w.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Devices behind a BACnet router are stored under the router's address
// and served with it.
func TestStoreSubDevices(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	db := "omniel_test_asset_subdevices"
	s, err := New(ctx, SinkConfig{Addr: []string{addr}, Database: db, FlushInterval: time.Hour, Config: Config{Cores: 2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
		s.Close()
	})
	routed := func(mac string, session map[string]any) *shark.Event {
		session["Source Network"], session["Source MAC"] = uint16(3), mac
		return event("bacnet", "udp", "192.168.0.24:47808", "192.168.0.50:47808", nil, session, nil)
	}
	s.WriteEvent(0, routed("1d", map[string]any{"Service": "I-Am", "Device Instance": uint32(29), "Vendor ID": uint32(42)}))
	s.WriteEvent(1, routed("6c", map[string]any{"Service": "I-Am", "Device Instance": uint32(108), "Vendor ID": uint32(42)}))
	s.Flush()
	// A later delta merges with the stored device.
	s.WriteEvent(1, routed("1d", map[string]any{"APDU Type": "ComplexACK", "Object Type": uint32(8), "Model Name": "SYSC MLX"}))
	s.Flush()

	page := handlerJSON[pageJSON](t, s.Store, "/api/v1/assets")
	if page.Total != 1 || len(page.Items[0].SubDevices) != 2 || !slices.Equal(page.Items[0].ICS, []string{"bacnet router"}) {
		t.Fatalf("list %+v", page)
	}
	d := handlerJSON[AssetJSON](t, s.Store, "/api/v1/assets/detail?ip=192.168.0.24")
	sub := d.SubDevices[0]
	if len(d.SubDevices) != 2 || sub.Network != 3 || sub.MAC != "1d" || sub.Device["device_id"] != "29" || sub.Device["model"] != "SYSC MLX" ||
		sub.Device["vendor"] != "Acuity Brands Lighting, Inc." || d.SubDevices[1].MAC != "6c" || len(d.Claims) != 0 {
		t.Fatalf("detail %+v", d)
	}
	// The router is found by the identity of a device behind it.
	for q, want := range map[string]int{"nothing-like-this": 0, "sysc+mlx": 1} {
		if page := handlerJSON[pageJSON](t, s.Store, "/api/v1/assets?q="+q); page.Total != want {
			t.Errorf("q=%s: %d assets, want %d", q, page.Total, want)
		}
	}
}

// Both routes serve the first maxSubDevices devices behind each router and
// the number of all of them.
func TestStoreSubDevicesLimit(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	db := "omniel_test_asset_subdevices_limit"
	s, err := New(ctx, SinkConfig{Addr: []string{addr}, Database: db, FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
		s.Close()
	})
	want := map[string]int{"10.0.0.1": maxSubDevices + 1, "10.0.0.2": maxSubDevices, "10.0.0.3": 1, "10.0.0.4": 0}
	for ip, n := range want {
		stmts := []string{fmt.Sprintf("INSERT INTO %s.assets (ip) VALUES ('%s')", db, ip)}
		if n > 0 {
			insert := fmt.Sprintf("INSERT INTO %s.asset_subdevices (ip, network, mac) SELECT toIPv6('%s'), 3, leftPad(toString(number), 5, '0') FROM numbers(%d)", db, ip, n)
			stmts = append(stmts, insert, insert) // a second delta is no second device
		}
		for _, stmt := range stmts {
			if err := s.conn.Exec(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	items := handlerJSON[pageJSON](t, s.Store, "/api/v1/assets").Items
	if len(items) != len(want) {
		t.Fatalf("%d assets", len(items))
	}
	for ip := range want {
		items = append(items, handlerJSON[AssetJSON](t, s.Store, "/api/v1/assets/detail?ip="+ip))
	}
	for _, a := range items {
		n := min(want[a.IP], maxSubDevices)
		if a.SubDevicesTotal != uint64(want[a.IP]) || len(a.SubDevices) != n {
			t.Errorf("%s: %d of %d sub-devices, want %d of %d", a.IP, len(a.SubDevices), a.SubDevicesTotal, n, want[a.IP])
			continue
		}
		if n > 0 && (a.SubDevices[0].MAC != "00000" || a.SubDevices[n-1].MAC != fmt.Sprintf("%05d", n-1)) {
			t.Errorf("%s: MACs %s to %s", a.IP, a.SubDevices[0].MAC, a.SubDevices[n-1].MAC)
		}
	}
}

// Every start sets the retention of existing tables, unless KeepTTL.
func TestNewSetsTTL(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	const db = "omniel_test_assets_ttl"
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	drop := func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) }
	drop()
	defer drop()
	for _, c := range []struct {
		days int
		keep bool
		want string // empty: no TTL
	}{{30, false, "(30)"}, {7, false, "(7)"}, {90, true, "(7)"}, {0, false, ""}, {90, true, ""}, {90, false, "(90)"}} {
		s, err := New(ctx, SinkConfig{Addr: []string{addr}, Database: db, TTLDays: c.days, KeepTTL: c.keep})
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		for _, table := range Tables {
			var engine string
			if err := conn.QueryRow(ctx, "SELECT engine_full FROM system.tables WHERE database = ? AND name = ?", db, table.Name).Scan(&engine); err != nil {
				t.Fatal(err)
			}
			if c.want == "" && strings.Contains(engine, " TTL ") || c.want != "" && !strings.Contains(engine, "TTL toDateTime(last_seen) + toIntervalDay"+c.want) {
				t.Errorf("%s, ttl_days %d, keep %v: %s", table.Name, c.days, c.keep, engine)
			}
		}
	}
}

func TestAPIQueryPreservesStoredEvidence(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.5")
	hostnames := make([]string, 0, 7)
	wantHostnames := make([]string, 0, 6)
	for i := range 6 {
		name := fmt.Sprintf("host-%d-%s.example.org", i, strings.Repeat("a", 180))
		hostnames = append(hostnames, name)
		wantHostnames = append(wantHostnames, name)
	}
	hostnames = append(hostnames, strings.ToUpper(wantHostnames[0]))

	longSoftware := "OpenSSH/9.8 " + strings.Repeat("s", 288)
	longHint := "ua: " + strings.Repeat("x", 260) + " Linux"
	var identity []string
	var wantDomains []string
	for i := range 6 {
		d := fmt.Sprintf("dept-%d-%s.example.org", i, strings.Repeat("d", 170))
		identity = append(identity, "ntlm DNS Domain Name: "+d)
		wantDomains = append(wantDomains, d)
	}
	identity = append(identity, "ntlm DNS Domain Name: "+strings.ToUpper(wantDomains[0]))

	s := &Store{
		db: "omniel",
		query: func(_ context.Context, sql string, _ map[string]string, dst any) error {
			switch {
			case strings.Contains(sql, "SELECT count() AS n"):
				return json.Unmarshal([]byte(`[{"n":1}]`), dst)
			case strings.Contains(sql, "FROM omniel.assets FINAL"):
				rows := []HostRow{{Host: Host{
					IP:        ip,
					FirstSeen: t0,
					LastSeen:  t0,
					Hostnames: hostnames,
					OSHints:   []string{longHint, strings.ToUpper(longHint)},
					Identity:  identity,
				}}}
				b, err := json.Marshal(rows)
				if err != nil {
					return err
				}
				return json.Unmarshal(b, dst)
			case strings.Contains(sql, "FROM omniel.asset_services FINAL"):
				rows := []ServiceRow{{Service: Service{
					IP:        ip,
					Transport: "tcp",
					Port:      22,
					FirstSeen: t0,
					LastSeen:  t0,
					Protocols: []string{"ssh"},
					Software:  []string{longSoftware, strings.ToUpper(longSoftware)},
					Flows:     1,
				}}}
				b, err := json.Marshal(rows)
				if err != nil {
					return err
				}
				return json.Unmarshal(b, dst)
			case strings.Contains(sql, "FROM omniel.asset_subdevices FINAL"):
				return json.Unmarshal([]byte(`[]`), dst)
			default:
				return fmt.Errorf("unexpected query: %s", sql)
			}
		},
	}

	checkAsset := func(label string, a AssetJSON) {
		t.Helper()
		if !slices.Equal(a.Hostnames, wantHostnames) {
			t.Errorf("%s hostnames count=%d, want %d", label, len(a.Hostnames), len(wantHostnames))
		}
		if len(a.Services) != 1 || !slices.Equal(a.Services[0].Software, []string{longSoftware}) {
			t.Errorf("%s software = %q (len=%d), want len %d", label, a.Services[0].Software, len(a.Services[0].Software[0]), len(longSoftware))
		}
		if !slices.Equal(a.OSHints, []string{longHint}) {
			t.Errorf("%s os_hints = %q (len=%d), want len %d", label, a.OSHints, len(a.OSHints[0]), len(longHint))
		}
		if a.OS != "Linux" {
			t.Errorf("%s os = %q, want Linux", label, a.OS)
		}
		if !slices.EqualFunc(a.Domains, wantDomains, strings.EqualFold) {
			t.Errorf("%s domains = %q (count=%d), want %d", label, a.Domains, len(a.Domains), len(wantDomains))
		}
	}

	page := handlerJSON[pageJSON](t, s, "/api/v1/assets")
	if len(page.Items) != 1 {
		t.Fatalf("list items = %d, want 1", len(page.Items))
	}
	checkAsset("list", page.Items[0])
	checkAsset("detail", handlerJSON[AssetJSON](t, s, "/api/v1/assets/detail?ip=10.0.0.5"))
}
