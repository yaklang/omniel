package clickhouse

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/yaklang/shark"
)

// TestMigrateFromFirstSchema upgrades tables created by the first release
// and checks they end up identical to freshly created ones and still take
// inserts.
func TestMigrateFromFirstSchema(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	old, fresh := "omniel_test_migrate", "omniel_test_migrate_fresh"
	for _, db := range []string{old, fresh} {
		must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
		t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	}

	createFirstSchema(t, conn, old)
	must(t, conn.Exec(ctx, "INSERT INTO "+old+".tls (ts, sni, alpn) VALUES (now64(9), 'old.test', ['h2'])"))
	must(t, conn.Exec(ctx, "INSERT INTO "+old+".dnp3 (ts, src_addr, func) VALUES (now64(9), 7, 129)"))

	must(t, migrate(ctx, conn, old, 7, false))
	must(t, migrate(ctx, conn, old, 7, false)) // idempotent
	must(t, migrate(ctx, conn, fresh, 7, false))

	if a, b := schemaOf(t, conn, old), schemaOf(t, conn, fresh); !reflect.DeepEqual(a, b) {
		t.Fatalf("upgraded schema differs from fresh:\n%v\n%v", a, b)
	}
	if versions := strs(t, conn, "SELECT toString(version) FROM "+old+".schema_migrations"); len(versions) != len(migrations) {
		t.Fatalf("recorded migrations %v", versions)
	}
	var sni, alpn string
	var offered []string
	var src uint16
	must(t, conn.QueryRow(ctx, "SELECT sni, alpn, alpn_offered FROM "+old+".tls").Scan(&sni, &alpn, &offered))
	must(t, conn.QueryRow(ctx, "SELECT src_addr FROM "+old+".dnp3").Scan(&src))
	if sni != "old.test" || alpn != "" || !reflect.DeepEqual(offered, []string{"h2"}) || src != 7 {
		t.Fatalf("old rows: %q %q %q %d", sni, alpn, offered, src)
	}

	// TTL follows the configuration both ways.
	must(t, migrate(ctx, conn, old, 0, false))
	if ttl := engines(t, conn, old)["conn"]; strings.Contains(ttl, " TTL ") {
		t.Fatalf("TTL not removed: %s", ttl)
	}
	s, err := New(ctx, Config{Addr: []string{addr}, Database: old, TTLDays: 3, FlushInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for table, engine := range engines(t, conn, old) {
		if !strings.Contains(engine, "TTL toDateTime(ts) + toIntervalDay(3)") {
			t.Errorf("%s: %s", table, engine)
		}
	}

	// The sink inserts into the upgraded tables.
	f, err := os.Open("../../schema/testdata/tls13-sni.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := shark.Analyze(ctx, f, func(e *shark.Event) error { return s.WriteEvent(0, e) }); err != nil {
		t.Fatal(err)
	}
	must(t, s.Close())
	if st := s.Stats(); st.Rows != 1 || st.FailedRows != 0 {
		t.Fatalf("stats %+v", st)
	}

	// A type change without a migration stops startup.
	must(t, conn.Exec(ctx, "ALTER TABLE "+old+".http MODIFY COLUMN status_code UInt32"))
	if err := migrate(ctx, conn, old, 3, false); err == nil || !strings.Contains(err.Error(), "http.status_code is UInt32") {
		t.Fatalf("type mismatch: %v", err)
	}
}

// KeepTTL leaves the retention of existing tables, and so their rows, alone;
// tables it creates have none until SetPendingTTL sets it, on them alone. A
// later start without it sets TTLDays on every table again.
func TestKeepTTL(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer conn.Close()
	const db = "omniel_test_keep_ttl"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	start := func(ttlDays int, keep bool) {
		t.Helper()
		s, err := New(ctx, Config{Addr: []string{addr}, Database: db, TTLDays: ttlDays, KeepTTL: keep})
		must(t, err)
		must(t, s.Close())
	}
	check := func(table, want string) {
		t.Helper()
		if engine := engines(t, conn, db)[table]; !strings.Contains(engine+" ", want) {
			t.Fatalf("%s: %s, want %q", table, engine, want)
		}
	}
	rows := func() (n uint64) {
		t.Helper()
		must(t, conn.Exec(ctx, "OPTIMIZE TABLE "+db+".conn FINAL")) // drops expired parts
		must(t, conn.QueryRow(ctx, "SELECT count() FROM "+db+".conn").Scan(&n))
		return n
	}

	start(365, false)
	must(t, conn.Exec(ctx, "INSERT INTO "+db+".conn (ts) SELECT now64(9) - INTERVAL 60 DAY FROM numbers(50)"))
	must(t, conn.Exec(ctx, "DROP TABLE "+db+".http"))
	start(30, true)
	start(30, true)
	check("conn", "toIntervalDay(365) ")
	if engine := engines(t, conn, db)["http"]; engine == "" || strings.Contains(engine, " TTL ") {
		t.Fatalf("new table: %q, want no TTL", engine)
	}
	pending := func(ttlDays int) {
		t.Helper()
		s, err := New(ctx, Config{Addr: []string{addr}, Database: db, TTLDays: ttlDays, KeepTTL: true})
		must(t, err)
		must(t, s.SetPendingTTL(ctx, ttlDays))
		must(t, s.Close())
	}
	pending(90)
	pending(30) // no longer pending
	check("conn", "toIntervalDay(365) ")
	check("http", "toIntervalDay(90) ")
	if n := rows(); n != 50 {
		t.Fatalf("%d of 50 rows left", n)
	}

	must(t, conn.Exec(ctx, "DROP TABLE "+db+".http"))
	start(30, true)
	start(0, false) // settles http without a TTL
	pending(30)
	if engine := engines(t, conn, db)["http"]; engine == "" || strings.Contains(engine, " TTL ") {
		t.Fatalf("TTL added: %q", engine)
	}
	if engine := engines(t, conn, db)["conn"]; strings.Contains(engine, " TTL ") {
		t.Fatalf("TTL added: %s", engine)
	}
	if n := rows(); n != 50 {
		t.Fatalf("%d of 50 rows left", n)
	}

	start(90, false)
	check("conn", "toIntervalDay(90) ")
	start(30, false)
	check("conn", "toIntervalDay(30) ")
	if n := rows(); n != 0 {
		t.Fatalf("%d expired rows left", n)
	}
}

// Instances starting together on one database all succeed, record every
// migration once and leave the current schema.
func TestMigrateConcurrently(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	const instances = 4
	conns := make([]driver.Conn, instances)
	for i := range conns {
		conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
		must(t, err)
		defer conn.Close()
		conns[i] = conn
	}
	conn := conns[0]
	db, fresh := "omniel_test_migrate_concurrent", "omniel_test_migrate_concurrent_fresh"
	for _, d := range []string{db, fresh} {
		must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+d))
		t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+d) })
	}
	must(t, migrate(ctx, conn, fresh, 7, false))
	want := schemaOf(t, conn, fresh)
	for _, upgrade := range []bool{true, false} {
		must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
		if upgrade {
			createFirstSchema(t, conn, db)
		}
		errs := make([]error, instances)
		var wg sync.WaitGroup
		for i, c := range conns {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = migrate(ctx, c, db, 7, false)
			}()
		}
		wg.Wait()
		must(t, errors.Join(errs...))
		if versions := strs(t, conn, "SELECT toString(version) FROM "+db+".schema_migrations"); len(versions) != len(migrations) {
			t.Errorf("upgrade %v: recorded migrations %v", upgrade, versions)
		}
		if got := schemaOf(t, conn, db); !reflect.DeepEqual(got, want) {
			t.Errorf("upgrade %v: schema differs from fresh:\n%v\n%v", upgrade, got, want)
		}
	}
}

// A lock left by a crashed instance delays migrations only until it expires.
func TestMigrateExpiredLock(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer conn.Close()
	defer func(d time.Duration) { lockExpiry = d }(lockExpiry)
	lockExpiry = 2 * time.Second
	db := "omniel_test_migrate_lock"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	must(t, conn.Exec(ctx, "CREATE DATABASE "+db))
	must(t, (&migrator{ctx: ctx, conn: conn, db: db}).lock())

	short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := (&migrator{ctx: short, conn: conn, db: db}).lock(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock taken twice: %v", err)
	}
	must(t, migrate(ctx, conn, db, 7, false))
	if left := strs(t, conn, "SELECT name FROM system.tables WHERE database = ? AND name = ?", db, lockTable); len(left) != 0 {
		t.Fatal("lock left behind")
	}
}

// Waiting for a lock left by a crash does not count towards StartTimeout.
func TestNewOutwaitsExpiredLock(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer conn.Close()
	defer func(d time.Duration) { lockExpiry = d }(lockExpiry)
	lockExpiry = 5 * time.Second
	const timeout = 3 * time.Second
	db := "omniel_test_migrate_lock_start"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	must(t, conn.Exec(ctx, "CREATE DATABASE "+db))
	must(t, (&migrator{ctx: ctx, conn: conn, db: db}).lock())

	begin := time.Now()
	s, err := New(ctx, Config{Addr: []string{addr}, Database: db, StartTimeout: timeout})
	must(t, err)
	must(t, s.Close())
	if waited := time.Since(begin); waited < timeout {
		t.Fatalf("lock taken over after %s", waited)
	}
}

// An instance that saw a lock expire leaves the lock that replaced it alone.
func TestMigrateExpireLockOnce(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer conn.Close()
	db := "omniel_test_migrate_lock_once"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	must(t, conn.Exec(ctx, "CREATE DATABASE "+db))
	m := &migrator{ctx: ctx, conn: conn, db: db}
	must(t, m.lock())
	expireLock(t, m, "1")
	expireLock(t, m, "1") // no lock at the moment
	must(t, m.lock())
	expireLock(t, m, "1")
	if held := strs(t, conn, "SELECT name FROM system.tables WHERE database = ? AND name = ?", db, lockTable); len(held) != 1 {
		t.Fatal("new lock removed")
	}
}

// A start without pending migrations removes expired locks. While a lock is
// held it leaves all of them, so that nobody moves the held one away.
func TestMigrateDropsExpiredLocksWithoutPending(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer conn.Close()
	defer func(d time.Duration) { lockExpiry = d }(lockExpiry)
	db := "omniel_test_migrate_lock_leftover"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	must(t, migrate(ctx, conn, db, 7, false))
	m := &migrator{ctx: ctx, conn: conn, db: db}
	must(t, m.lock())
	expireLock(t, m, "1")
	must(t, m.lock())

	locks := func() []string {
		return strs(t, conn, "SELECT name FROM system.tables WHERE database = ? AND startsWith(name, ?) ORDER BY name", db, lockTable)
	}
	must(t, migrate(ctx, conn, db, 7, false))
	expireLock(t, m, "1") // by an instance that saw the first lock expire
	if left := locks(); !reflect.DeepEqual(left, []string{lockTable, lockTable + "_1"}) {
		t.Fatalf("locks %v, want the held one and the one moved away", left)
	}
	lockExpiry = time.Second
	time.Sleep(lockExpiry + 1100*time.Millisecond)
	must(t, migrate(ctx, conn, db, 7, false))
	if left := locks(); len(left) != 0 {
		t.Fatalf("locks left behind: %v", left)
	}
}

// hookConn calls before ahead of every statement.
type hookConn struct {
	driver.Conn
	before func(stmt string)
}

func (c hookConn) Exec(ctx context.Context, stmt string, args ...any) error {
	c.before(stmt)
	return c.Conn.Exec(ctx, stmt, args...)
}

func TestMigrateRemoveTTLConcurrently(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer conn.Close()
	other, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer other.Close()
	const db = "omniel_test_remove_ttl"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	defer conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
	must(t, migrate(ctx, conn, db, 7, false))

	// Let the other instance finish after this one has read the old TTL.
	removed := false
	hooked := hookConn{conn, func(stmt string) {
		if !removed && strings.HasSuffix(stmt, " REMOVE TTL") {
			must(t, migrate(ctx, other, db, 0, false))
			removed = true
		}
	}}
	must(t, migrate(ctx, hooked, db, 0, false))
	if !removed {
		t.Fatal("expected concurrent TTL removal")
	}
	for table, engine := range engines(t, conn, db) {
		if strings.Contains(engine, " TTL ") {
			t.Errorf("%s still has a TTL: %s", table, engine)
		}
	}
}

// A start without pending migrations that finds an expired lock leaves the
// lock alone that another instance replaces it with in the meantime.
func TestMigrateKeepsLockTakenOverWithoutPending(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer conn.Close()
	defer func(d time.Duration) { lockExpiry = d }(lockExpiry)
	db := "omniel_test_migrate_lock_replaced"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	must(t, migrate(ctx, conn, db, 7, false))
	other := &migrator{ctx: ctx, conn: conn, db: db}
	must(t, other.lock())
	lockExpiry = time.Second
	time.Sleep(lockExpiry + 1100*time.Millisecond)

	created := strs(t, conn, "SELECT toString(toUnixTimestamp(metadata_modification_time)) FROM system.tables WHERE database = ? AND name = ?", db, lockTable)[0]
	replaced := false
	hooked := hookConn{conn, func(stmt string) {
		if replaced || !strings.Contains(stmt, lockTable) {
			return
		}
		replaced = true
		expireLock(t, other, created)
		must(t, other.lock())
	}}
	must(t, migrate(ctx, hooked, db, 7, false))
	if !replaced {
		t.Fatal("expired lock not touched")
	}
	left := strs(t, conn, "SELECT name FROM system.tables WHERE database = ? AND startsWith(name, ?) ORDER BY name", db, lockTable)
	if !reflect.DeepEqual(left, []string{lockTable, lockTable + "_" + created}) {
		t.Fatalf("locks %v, want the new one and the one moved away", left)
	}
}

func expireLock(t *testing.T, m *migrator, created string) {
	t.Helper()
	_, err := m.expireLock(created)
	must(t, err)
}

// Instances that find the same expired lock take it over one at a time.
func TestMigrateExpiredLockConcurrently(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	defer func(d time.Duration) { lockExpiry = d }(lockExpiry)
	lockExpiry = 2 * time.Second
	const instances = 12
	conns := make([]driver.Conn, instances)
	for i := range conns {
		conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
		must(t, err)
		defer conn.Close()
		must(t, conn.Ping(ctx))
		conns[i] = conn
	}
	conn := conns[0]
	db := "omniel_test_migrate_lock_concurrent"
	must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	createFirstSchema(t, conn, db)
	must(t, (&migrator{ctx: ctx, conn: conn, db: db}).lock())
	time.Sleep(lockExpiry + 1100*time.Millisecond)

	errs := make([]error, instances)
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = migrate(ctx, c, db, 7, false)
		}()
	}
	wg.Wait()
	must(t, errors.Join(errs...))
	if versions := strs(t, conn, "SELECT toString(version) FROM "+db+".schema_migrations"); len(versions) != len(migrations) {
		t.Errorf("recorded migrations %v", versions)
	}
	if left := strs(t, conn, "SELECT name FROM system.tables WHERE database = ? AND startsWith(name, ?)", db, lockTable); len(left) != 0 {
		t.Errorf("locks left behind: %v", left)
	}
}

func migrate(ctx context.Context, conn driver.Conn, db string, ttlDays int, keepTTL bool) error {
	return (&migrator{ctx: ctx, conn: conn, db: db}).migrate(ttlDays, keepTTL)
}

func createFirstSchema(t *testing.T, conn driver.Conn, db string) {
	t.Helper()
	ddl, err := os.ReadFile("testdata/ddl-757ff83.sql")
	must(t, err)
	must(t, conn.Exec(context.Background(), "CREATE DATABASE "+db))
	for _, stmt := range strings.Split(strings.TrimSpace(string(ddl)), ";\n") {
		must(t, conn.Exec(context.Background(), strings.ReplaceAll(stmt, "omniel.", db+".")))
	}
}

// schemaOf lists every table's columns, in order, and skip indexes.
func schemaOf(t *testing.T, conn driver.Conn, db string) []string {
	return append(
		strs(t, conn, "SELECT concat(table, '.', name, ' ', type) FROM system.columns WHERE database = ? ORDER BY table, position", db),
		strs(t, conn, "SELECT concat(table, '.', name, ' ', expr, ' ', type_full, ' ', toString(granularity)) FROM system.data_skipping_indices WHERE database = ? ORDER BY table, name", db)...)
}

func strs(t *testing.T, conn driver.Conn, query string, args ...any) []string {
	rows, err := conn.Query(context.Background(), query, args...)
	must(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		must(t, rows.Scan(&s))
		out = append(out, s)
	}
	must(t, rows.Err())
	return out
}

func engines(t *testing.T, conn driver.Conn, db string) map[string]string {
	m := &migrator{ctx: context.Background(), conn: conn, db: db}
	out, err := m.pairs("SELECT name, engine_full FROM system.tables WHERE database = ? AND name != 'schema_migrations'", db)
	must(t, err)
	return out
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
