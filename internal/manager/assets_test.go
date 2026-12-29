package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/asset"
)

// Both probes report the same IPs at the same time. Paging must break ties
// by probe, and FINAL must merge deltas only within each probe.
func TestFleetAssets(t *testing.T) {
	endpoint := os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE_HTTP not set")
	}
	db := fmt.Sprintf("omniel_test_inventory_%d", time.Now().UnixNano())
	cfg := ClickHouseConfig{HTTP: endpoint, Database: db, ProbePrefix: db + "_probe_"}
	cfg.defaults()
	f := newFleet(cfg)
	ctx := context.Background()
	exec := func(sql string) {
		t.Helper()
		if _, err := f.query(ctx, sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	defer exec("DROP DATABASE IF EXISTS " + db)
	for _, probe := range []string{"east", "west"} {
		name := f.database(probe)
		defer exec("DROP DATABASE IF EXISTS " + name)
		for _, sql := range asset.DDL(name, 0) {
			exec(sql)
		}
		exec("INSERT INTO " + name + ".assets (ip, last_seen, flows, packets_in, hostnames) " +
			"SELECT toIPv6(concat('10.1.0.', toString(number+1))), toDateTime64('2026-01-01 00:00:00.123', 3, 'UTC'), 1, 2, ['" + probe + "'] FROM numbers(100)")
		exec("INSERT INTO " + name + ".assets (ip, flows, packets_in) VALUES ('10.1.0.1', 2, 3)")
		exec("INSERT INTO " + name + ".asset_services (ip, transport, port, protocols, software, flows) " +
			"VALUES ('10.1.0.1', 'tcp', 80, ['http'], ['" + probe + "'], 3)")
		exec("INSERT INTO " + name + ".asset_subdevices (ip, network, mac, last_seen, identity) " +
			"VALUES ('10.1.0.1', 3, '1d', '2026-01-01 00:00:00.123', ['bacnet Model Name: " + probe + "'])")
	}
	if err := f.sync(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := cfg.Store()
	if err != nil {
		t.Fatal(err)
	}
	srv := api.NewServer(api.ServerConfig{Store: store, Assets: store.AssetHandler(), BackendName: "manager"})
	get := func(query string, total, size int) asset.AssetJSON {
		t.Helper()
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/assets?"+query, nil))
		var p api.PageResult[asset.AssetJSON]
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Total != total || len(p.Items) != size {
			t.Fatalf("%s: %d %.500s", query, w.Code, w.Body.String())
		}
		return p.Items[0]
	}
	seen := time.Date(2026, 1, 1, 0, 0, 0, 123_000_000, time.UTC)
	check := func(a asset.AssetJSON, probe string) {
		t.Helper()
		if a.IP != "10.1.0.1" || a.Probe != probe || a.Flows != 3 || a.PacketsIn != 5 || a.LastSeenNs != seen.UnixNano() ||
			len(a.Services) != 1 || !slices.Equal(a.Services[0].Software, []string{probe}) ||
			len(a.SubDevices) != 1 || a.SubDevicesTotal != 1 || a.SubDevices[0].MAC != "1d" || a.SubDevices[0].Device["model"] != probe || a.SubDevices[0].LastSeenNs != seen.UnixNano() {
			t.Errorf("want merged %s row with its own software, got %+v", probe, a)
		}
	}
	check(get("page_size=200", 200, 200), "east")
	check(get("page_size=1&page=2", 200, 1), "west")
	check(get("net=10.1.0.0/24&q=wes&service=http&probe=west", 1, 1), "west")
}

// While a probe has an assets table from before the identity column, the
// fleet table lacks it: assets have no claims, and q matches the other fields.
func TestFleetAssetsWithoutIdentity(t *testing.T) {
	endpoint := os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE_HTTP not set")
	}
	db := fmt.Sprintf("omniel_test_identity_%d", time.Now().UnixNano())
	cfg := ClickHouseConfig{HTTP: endpoint, Database: db, ProbePrefix: db + "_probe_"}
	cfg.defaults()
	f := newFleet(cfg)
	ctx := context.Background()
	exec := func(sql string) {
		t.Helper()
		if _, err := f.query(ctx, sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	defer exec("DROP DATABASE IF EXISTS " + db)
	for i, probe := range []string{"new", "old"} {
		name := f.database(probe)
		defer exec("DROP DATABASE IF EXISTS " + name)
		for _, sql := range asset.DDL(name, 0) {
			exec(sql)
		}
		exec(fmt.Sprintf("INSERT INTO %s.assets (ip, hostnames, macs, os_hints, identity) VALUES ('10.1.0.%d', ['host-%s'], ['02:00:00:00:00:0%d'], ['ua: \\xff'], ['modbus Vendor Name: Acme'])", name, i+1, probe, i+1))
	}
	store, err := cfg.Store()
	if err != nil {
		t.Fatal(err)
	}
	srv := api.NewServer(api.ServerConfig{Store: store, Assets: store.AssetHandler(), BackendName: "manager"})
	check := func(totals map[string]int, claims int) {
		t.Helper()
		if err := f.sync(ctx); err != nil {
			t.Fatal(err)
		}
		for query, want := range totals {
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/assets?"+query, nil))
			var p api.PageResult[asset.AssetJSON]
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Total != want {
				t.Errorf("%q: %d %.500s, want %d assets", query, w.Code, w.Body.String(), want)
			}
			for _, a := range p.Items {
				if len(a.Claims) != claims {
					t.Errorf("%q: %s has claims %v, want %d", query, a.IP, a.Claims, claims)
				}
			}
		}
	}
	check(map[string]int{"": 2, "q=host-old": 1, "q=00:01": 1, "q=10.1.0.": 2, "q=acme": 2, "q=missing": 0}, 1)
	exec("ALTER TABLE " + f.database("old") + ".assets DROP COLUMN identity")
	check(map[string]int{"": 2, "q=host-old": 1, "q=00:01": 1, "q=10.1.0.": 2, "q=acme": 0, "q=missing": 0}, 0)
}
