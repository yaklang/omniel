package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
)

// Two probes observe the same flow. Opening the older row must not show
// the newer probe's flow, protocol logs or alerts.
func TestFleetFlowProbe(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := fmt.Sprintf("omniel_test_fleet_%d", time.Now().UnixNano())
	cfg := ClickHouseConfig{HTTP: endpoint, Database: db, ProbePrefix: db + "_sensor_"}
	cfg.defaults()
	f := newFleet(cfg)
	exec := func(sql string) {
		t.Helper()
		if _, err := f.query(ctx, sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	defer exec("DROP DATABASE IF EXISTS " + db)
	for i, probe := range []string{"east", "west"} {
		name := f.database(probe)
		defer exec("DROP DATABASE IF EXISTS " + name)
		sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: name})
		if err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
		exec(fmt.Sprintf("INSERT INTO %s.conn (ts, community_id, vlan) VALUES (%d, 'same', %d)", name, 1700000000+i, 10*i))
		exec(fmt.Sprintf("INSERT INTO %s.dns (community_id, query) VALUES ('same', '%s')", name, probe))
		exec(fmt.Sprintf("INSERT INTO %s.alerts (community_id, detail) VALUES ('same', '%s')", name, probe))
	}
	if err := f.sync(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := cfg.Store()
	if err != nil {
		t.Fatal(err)
	}
	srv := api.NewServer(api.ServerConfig{Store: store, BackendName: "manager"})
	get := func(path string, out any) {
		t.Helper()
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/flows"+path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	for want, vlan := range map[string]*uint16{"[west east]": nil, "[east]": new(uint16)} {
		if probes, err := f.locate(ctx, "same", pcapstore.Query{VLAN: vlan}); err != nil || fmt.Sprint(probes) != want {
			t.Fatalf("probes %v, %v, want %s", probes, err, want)
		}
	}
	var list api.PageResult[api.Flow]
	get("", &list)
	if len(list.Items) != 2 || list.Items[0].Probe != "west" || list.Items[1].Probe != "east" {
		t.Fatalf("flows %+v", list.Items)
	}
	details := func() {
		t.Helper()
		for path, want := range map[string]string{"/detail?community_id=same&probe=east": "east", "/same": "west"} {
			var detail api.FlowDetail
			get(path, &detail)
			if detail.Flow.Probe != want || len(detail.Alerts) != 1 || detail.Alerts[0].Detail != want ||
				len(detail.Protocols) != 1 || detail.Protocols[0].Fields["query"] != want {
				t.Fatalf("%s: %+v", path, detail)
			}
		}
	}
	details()

	// Probes of a release without the encapsulation column.
	for _, probe := range []string{"east", "west"} {
		for _, table := range []string{"dns", "alerts"} {
			exec("ALTER TABLE " + f.database(probe) + "." + table + " DROP COLUMN encapsulation")
		}
	}
	if err := f.sync(ctx); err != nil {
		t.Fatal(err)
	}
	details()
}
