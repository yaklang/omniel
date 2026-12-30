package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/schema"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
)

// A fleet table whose replacement cannot be created keeps answering queries
// with its old columns.
func TestFleetReplaceFailure(t *testing.T) {
	exists, replaced := true, false
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch sql := strings.TrimSpace(string(body)); {
		case strings.HasPrefix(sql, "CREATE DATABASE"), strings.HasPrefix(sql, "SELECT name FROM system.tables"):
		case strings.HasPrefix(sql, "SELECT table, database"):
			fmt.Fprintln(w, `{"table":"conn","database":"omniel_fleet","cols":[["ts","DateTime"]]}`)
			fmt.Fprintln(w, `{"table":"conn","database":"omniel_probe_east","cols":[["ts","DateTime"],["vlan","UInt16"]]}`)
		case strings.HasPrefix(sql, "DROP TABLE"):
			exists = false
		case strings.HasPrefix(sql, "SELECT _database") && exists:
			fmt.Fprintln(w, "omniel_probe_east")
		default:
			replaced = replaced || strings.HasPrefix(sql, "CREATE OR REPLACE TABLE")
			http.Error(w, "failed", http.StatusInternalServerError)
		}
	}))
	defer ch.Close()
	cfg := ClickHouseConfig{HTTP: ch.URL}
	cfg.defaults()
	f := newFleet(cfg)
	if err := f.sync(context.Background()); err == nil {
		t.Fatal("sync succeeded")
	}
	if !replaced {
		t.Fatal("sync failed before the replacement")
	}
	if probes, err := f.locate(context.Background(), "id", pcapstore.Query{}); err != nil || fmt.Sprint(probes) != "[east]" {
		t.Fatalf("probes %v, %v", probes, err)
	}
}

// Tables no probe has yet are created with the manager's own columns, once.
func TestFleetMissingTables(t *testing.T) {
	fleet := map[string]string{} // system.columns rows by table
	created := 0
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch sql := strings.TrimSpace(string(body)); {
		case strings.HasPrefix(sql, "CREATE OR REPLACE TABLE omniel_fleet."):
			created++
			name, def, _ := strings.Cut(strings.TrimPrefix(sql, "CREATE OR REPLACE TABLE omniel_fleet."), " (")
			def, _, _ = strings.Cut(def, ") ENGINE")
			var cols [][2]string
			for _, col := range strings.Split(def, ", `") {
				col, typ, _ := strings.Cut(strings.TrimPrefix(col, "`"), "` ")
				cols = append(cols, [2]string{col, typ})
			}
			row, _ := json.Marshal(map[string]any{"table": name, "database": "omniel_fleet", "cols": cols})
			fleet[name] = string(row)
		case strings.HasPrefix(sql, "SELECT table, database"):
			for _, row := range fleet {
				fmt.Fprintln(w, row)
			}
			fmt.Fprintln(w, `{"table":"conn","database":"omniel_probe_east","cols":[["ts","DateTime"]]}`)
		}
	}))
	defer ch.Close()
	cfg := ClickHouseConfig{HTTP: ch.URL}
	cfg.defaults()
	f := newFleet(cfg)
	for range 2 {
		if err := f.sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"assets", "asset_services", "asset_subdevices"}
	for _, table := range schema.Tables {
		want = append(want, table.Name)
	}
	for _, name := range want {
		if fleet[name] == "" {
			t.Errorf("no fleet table %s", name)
		}
	}
	if created != len(want) {
		t.Errorf("%d tables created in two syncs, want %d", created, len(want))
	}
	if want := `{"cols":[["ts","DateTime"]],"database":"omniel_fleet","table":"conn"}`; fleet["conn"] != want {
		t.Errorf("conn %s, want the probe's columns", fleet["conn"])
	}
}

// A fleet table has the columns that every probe has: a Merge table cannot
// read a column that one of its tables lacks.
func TestFleetCommonColumns(t *testing.T) {
	var ddl string
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch sql := strings.TrimSpace(string(body)); {
		case strings.HasPrefix(sql, "CREATE OR REPLACE TABLE omniel_fleet.alerts "):
			ddl = sql
		case strings.HasPrefix(sql, "SELECT table, database"):
			fmt.Fprintln(w, `{"table":"alerts","database":"omniel_fleet","cols":[["ts","DateTime"],["encapsulation","String"],["detail","String"]]}`)
			fmt.Fprintln(w, `{"table":"alerts","database":"omniel_probe_east","cols":[["ts","DateTime"],["encapsulation","String"],["detail","String"]]}`)
			fmt.Fprintln(w, `{"table":"alerts","database":"omniel_probe_west","cols":[["ts","DateTime"],["detail","String"]]}`)
		}
	}))
	defer ch.Close()
	cfg := ClickHouseConfig{HTTP: ch.URL}
	cfg.defaults()
	if err := newFleet(cfg).sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := "(`ts` DateTime, `detail` String)"; !strings.Contains(ddl, want) {
		t.Errorf("fleet table %q, want columns %s", ddl, want)
	}
}

// A fleet table over another prefix is replaced although its columns match.
func TestFleetStalePrefix(t *testing.T) {
	var created []string
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch sql := strings.TrimSpace(string(body)); {
		case strings.HasPrefix(sql, "CREATE OR REPLACE TABLE "):
			created = append(created, sql)
		case strings.HasPrefix(sql, "SELECT name FROM system.tables"):
			fmt.Fprintln(w, "conn")
		case strings.HasPrefix(sql, "SELECT table, database"):
			for _, table := range []string{"conn", "dns"} {
				for _, db := range []string{"omniel_fleet", "new_east"} {
					fmt.Fprintf(w, `{"table":%q,"database":%q,"cols":[["ts","DateTime"]]}`+"\n", table, db)
				}
			}
		}
	}))
	defer ch.Close()
	cfg := ClickHouseConfig{HTTP: ch.URL, ProbePrefix: "new_"}
	cfg.defaults()
	if err := newFleet(cfg).sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	ddl := strings.Join(created, "\n")
	if !strings.Contains(ddl, "omniel_fleet.conn (`ts` DateTime) ENGINE = Merge(REGEXP('^new_'), '^conn$')") {
		t.Errorf("conn not replaced:\n%s", ddl)
	}
	if strings.Contains(ddl, "omniel_fleet.dns ") {
		t.Errorf("dns replaced without a change:\n%s", ddl)
	}
}

// Every query answers before any probe has written, and while the probes
// have only some of the tables.
func TestFleetQueriesWithoutProbeTables(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := fmt.Sprintf("omniel_test_missing_%d", time.Now().UnixNano())
	cfg := ClickHouseConfig{HTTP: endpoint, Database: db, ProbePrefix: db + "_sensor_"}
	cfg.defaults()
	f := newFleet(cfg)
	query := func(sql string) string {
		t.Helper()
		out, err := f.query(ctx, sql, nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	probe := f.database("east")
	defer query("DROP DATABASE IF EXISTS " + db)
	defer query("DROP DATABASE IF EXISTS " + probe)
	store, err := cfg.Store()
	if err != nil {
		t.Fatal(err)
	}
	srv := api.NewServer(api.ServerConfig{Store: store, Assets: store.AssetHandler(), BackendName: "manager"})
	check := func(paths map[string]int) {
		t.Helper()
		if err := f.sync(ctx); err != nil {
			t.Fatal(err)
		}
		// A second sync finds nothing to replace.
		uuids := "SELECT name, uuid FROM system.tables WHERE database = '" + db + "' ORDER BY name"
		before := query(uuids)
		if err := f.sync(ctx); err != nil {
			t.Fatal(err)
		}
		if after := query(uuids); after != before {
			t.Errorf("tables replaced without a change:\n%s\n%s", before, after)
		}
		for path, code := range paths {
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/"+path, nil))
			if w.Code != code {
				t.Errorf("%s: %d %s, want %d", path, w.Code, w.Body, code)
			}
		}
	}
	paths := map[string]int{"flows": 200, "flows/detail?community_id=same": 404, "protocols": 200, "alerts": 200,
		"overview": 200, "assets": 200, "assets/detail?ip=10.0.0.1": 404}
	check(paths)

	sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: probe})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	query("DROP TABLE " + probe + ".alerts")
	query("DROP TABLE " + probe + ".http")
	query("INSERT INTO " + probe + ".conn (ts, community_id) VALUES (1700000000, 'same')")
	paths["flows/detail?community_id=same"] = 200
	check(paths)
}

// After a prefix change the fleet tables cover the databases with the new
// prefix, although the columns are the same.
func TestFleetProbePrefixChange(t *testing.T) {
	native, endpoint := os.Getenv("OMNIEL_CLICKHOUSE"), os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if native == "" || endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE or OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := fmt.Sprintf("omniel_test_prefix_%d", time.Now().UnixNano())
	// The second prefix is the start of the first one, the third is unrelated.
	for _, prefix := range []string{db + "_old_", db + "_o", db + "_new_"} {
		cfg := ClickHouseConfig{HTTP: endpoint, Database: db, ProbePrefix: prefix}
		cfg.defaults()
		f := newFleet(cfg)
		query := func(sql string) string {
			t.Helper()
			out, err := f.query(ctx, sql, nil)
			if err != nil {
				t.Fatal(err)
			}
			return string(out)
		}
		probe := f.database("east")
		defer query("DROP DATABASE IF EXISTS " + db)
		defer query("DROP DATABASE IF EXISTS " + probe)
		// The manager restarts before the probe creates its new database.
		if err := f.sync(ctx); err != nil {
			t.Fatal(err)
		}
		sink, err := clickhouse.New(ctx, clickhouse.Config{Addr: []string{native}, Database: probe})
		if err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
		query("INSERT INTO " + probe + ".conn (ts, community_id) VALUES (1700000000, '" + prefix + "')")
		if err := f.sync(ctx); err != nil {
			t.Fatal(err)
		}
		if probes, err := f.locate(ctx, prefix, pcapstore.Query{}); err != nil || fmt.Sprint(probes) != "[east]" {
			t.Errorf("prefix %s: probes %v, %v", prefix, probes, err)
		}
		stale := query("SELECT name, engine_full FROM system.tables WHERE database = '" + db +
			"' AND position(engine_full, '^" + prefix + "\\'') = 0")
		if stale != "" {
			t.Errorf("prefix %s: tables over other databases:\n%s", prefix, stale)
		}
		uuids := "SELECT name, uuid FROM system.tables WHERE database = '" + db + "' ORDER BY name"
		before := query(uuids)
		if err := f.sync(ctx); err != nil {
			t.Fatal(err)
		}
		if after := query(uuids); after != before {
			t.Errorf("prefix %s: tables replaced without a change", prefix)
		}
	}
}

// Queries keep working while fleet tables are replaced.
func TestFleetReplaceDuringQueries(t *testing.T) {
	endpoint := os.Getenv("OMNIEL_CLICKHOUSE_HTTP")
	if endpoint == "" {
		t.Skip("OMNIEL_CLICKHOUSE_HTTP not set")
	}
	ctx := context.Background()
	db := fmt.Sprintf("omniel_test_replace_%d", time.Now().UnixNano())
	cfg := ClickHouseConfig{HTTP: endpoint, Database: db, ProbePrefix: db + "_sensor_"}
	cfg.defaults()
	f := newFleet(cfg)
	exec := func(sql string) {
		t.Helper()
		if _, err := f.query(ctx, sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	probe := f.database("east")
	defer exec("DROP DATABASE IF EXISTS " + db)
	defer exec("DROP DATABASE IF EXISTS " + probe)
	exec("CREATE DATABASE " + probe)
	exec("CREATE TABLE " + probe + ".conn (ts DateTime64(9), community_id String) ENGINE = MergeTree ORDER BY ts")
	exec("INSERT INTO " + probe + ".conn VALUES (now64(9), 'same')")
	if err := f.sync(ctx); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if _, err := f.locate(ctx, "same", pcapstore.Query{}); err != nil {
				done <- err
				return
			}
		}
	}()
	for i := range 30 {
		exec(fmt.Sprintf("ALTER TABLE %s.conn ADD COLUMN c%d UInt8", probe, i))
		if err := f.sync(ctx); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	exec("SELECT c29 FROM " + db + ".conn")
}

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
			if detail.Flow.Probe != want || len(detail.Alerts) != 1 || detail.Alerts[0].Detail != want || detail.Alerts[0].Probe != want ||
				len(detail.Protocols) != 1 || detail.Protocols[0].Fields["query"] != want || detail.Protocols[0].Probe != want {
				t.Fatalf("%s: %+v", path, detail)
			}
		}
	}
	details()

	// Probes of a release without the encapsulation and forwarded_for
	// columns, first next to an upgraded one, then alone.
	for _, probe := range []string{"west", "east"} {
		for _, table := range []string{"dns", "alerts"} {
			exec("ALTER TABLE " + f.database(probe) + "." + table + " DROP COLUMN encapsulation")
		}
		exec("ALTER TABLE " + f.database(probe) + ".alerts DROP COLUMN forwarded_for")
		if err := f.sync(ctx); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"alerts", "protocols", "overview"} {
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/"+path, nil))
			var page struct{ Total int }
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != 200 || path != "overview" && page.Total != 2 {
				t.Errorf("%s without the columns on %s: %d %s", path, probe, w.Code, w.Body)
			}
		}
		details()
	}

	// Once every probe has the column, so does the fleet.
	for _, probe := range []string{"east", "west"} {
		exec("ALTER TABLE " + f.database(probe) + ".alerts ADD COLUMN encapsulation LowCardinality(String)")
	}
	if err := f.sync(ctx); err != nil {
		t.Fatal(err)
	}
	exec("SELECT encapsulation FROM " + db + ".alerts")

	// Both probes recorded the same event.
	for _, probe := range []string{"east", "west"} {
		exec("INSERT INTO " + f.database(probe) + ".dns (community_id) VALUES ('shared')")
		exec("INSERT INTO " + f.database(probe) + ".alerts (community_id) VALUES ('shared')")
	}
	logs, err := store.QueryProtocols(ctx, api.ProtocolFilter{CommunityID: "shared", Protocol: "dns"})
	if err != nil || len(logs.Items) != 2 || logs.Items[0].ID == logs.Items[1].ID {
		t.Errorf("expected distinct protocol IDs across probes, got %+v, %v", logs.Items, err)
	}
	alerts, err := store.QueryAlerts(ctx, api.AlertFilter{CommunityID: "shared"})
	if err != nil || len(alerts.Items) != 2 || alerts.Items[0].ID == alerts.Items[1].ID {
		t.Errorf("expected distinct alert IDs across probes, got %+v, %v", alerts.Items, err)
	}

	// Both probes logged the same ID, but only the east flow spans three hours.
	start := time.Unix(1700000000, 0)
	for probe, duration := range map[string]time.Duration{"east": 3 * time.Hour, "west": time.Minute} {
		exec(fmt.Sprintf("INSERT INTO %s.conn (ts, community_id, duration_ns) VALUES (fromUnixTimestamp64Nano(%d), 'long', %d)",
			f.database(probe), start.UnixNano(), duration))
	}
	end := start.Add(3 * time.Hour)
	q := pcapstore.Query{StartNs: end.Add(-10 * time.Minute).UnixNano(), EndNs: end.UnixNano()}
	if probes, err := f.locate(ctx, "long", q); err != nil || fmt.Sprint(probes) != "[east]" {
		t.Fatalf("late window: probes %v, %v, want [east]", probes, err)
	}
}
