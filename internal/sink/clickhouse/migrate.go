package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/yaklang/omniel/internal/schema"
)

// Schema upgrades. Tables follow schema.Tables, so most changes need no
// migration: every start creates missing tables, adds missing columns (in
// struct order), skip indexes and the insert deduplication window, and sets
// every table's TTL to TTLDays. With KeepTTL, existing tables keep their TTL
// and new ones wait for SetTTL or SetPendingTTL to set one.
//
// What cannot be derived from the row structs, a column changing type,
// renamed or removed, is a versioned migration. Pending migrations run once
// each, in order, before that reconciliation; schema_migrations records
// them. A migration sees whatever an older omniel left behind, possibly
// nothing, so it inspects columns before altering them. Startup fails while
// a column has another type or a column exists that no row struct has:
// inserts name every table column and would fail. See docs/schema.md.

type migration struct {
	version uint32
	name    string
	up      func(*migrator) error
}

var migrations = []migration{
	{1, "tls.alpn holds the negotiated protocol, dnp3.func becomes function", func(m *migrator) error {
		// The old alpn is the offered list, now alpn_offered. The old func
		// is the raw function code; there is nothing to convert.
		cols, err := m.columnTypes("tls")
		if err != nil {
			return err
		}
		if cols["alpn"] == "Array(String)" {
			if err := m.alter("tls", "RENAME COLUMN alpn TO alpn_offered"); err != nil {
				return err
			}
		}
		return m.dropColumn("dnp3", "func", "UInt8")
	}},
	{40, "quic, dhcp, local_names, dcerpc, arp and protocol_events tables; postgresql rows become one per query", func(*migrator) error {
		// Reconciliation creates the tables and the new postgresql
		// columns. Older postgresql rows are one per message; applied_at
		// tells them apart.
		return nil
	}},
}

type migrator struct {
	ctx  context.Context
	conn driver.Conn
	db   string

	renew func() // restarts the timeout of ctx; nil if it has none
}

// setTimeout ends ctx after d, which renew starts anew. Waiting for the
// migration lock renews it, so only the parent context, limited to the expiry
// of a lock and a timeout before and after it, bounds that wait. An instance
// holding the lock has d left and gives up long before the lock expires.
func (m *migrator) setTimeout(d time.Duration) context.CancelFunc {
	parent, stop := context.WithTimeout(m.ctx, lockExpiry+2*d)
	cancel := func() {}
	m.renew = func() {
		cancel()
		m.ctx, cancel = context.WithTimeout(parent, d)
	}
	m.renew()
	return stop
}

// migrate brings the database to the current schema with ttlDays retention;
// keepTTL limits that to the tables it creates.
func (m *migrator) migrate(ttlDays int, keepTTL bool) error {
	for _, stmt := range []string{
		"CREATE DATABASE IF NOT EXISTS " + m.db,
		"CREATE TABLE IF NOT EXISTS " + m.db + ".schema_migrations (version UInt32, name String, applied_at DateTime('UTC') DEFAULT now()) ENGINE = MergeTree ORDER BY version",
	} {
		if err := m.exec(stmt); err != nil {
			return err
		}
	}
	if err := m.runPending(); err != nil {
		return err
	}
	var errs []error
	for _, t := range schema.Tables {
		errs = append(errs, m.reconcile(t, ttlDays, keepTTL))
	}
	return errors.Join(errs...)
}

// runPending applies the pending migrations, one instance at a time.
func (m *migrator) runPending() error {
	todo, err := m.pending()
	if err != nil {
		return err
	}
	if len(todo) == 0 {
		if err := m.dropLeftLocks(); err != nil {
			slog.Warn("expired clickhouse migration locks not removed", "database", m.db, "err", err)
		}
		return nil
	}
	if err := m.lock(); err != nil {
		return err
	}
	defer m.unlock()
	// Another instance may have applied them before this one got the lock.
	if todo, err = m.pending(); err != nil {
		return err
	}
	for _, mg := range todo {
		if err := mg.up(m); err != nil {
			return fmt.Errorf("clickhouse: migration %d (%s): %w", mg.version, mg.name, err)
		}
		if err := m.conn.Exec(m.ctx, "INSERT INTO "+m.db+".schema_migrations (version, name) VALUES (?, ?)", mg.version, mg.name); err != nil {
			return fmt.Errorf("clickhouse: record migration %d: %w", mg.version, err)
		}
		slog.Info("clickhouse migration applied", "database", m.db, "version", mg.version, "name", mg.name)
	}
	return m.dropExpiredLocks()
}

// lockTable exists while an instance runs migrations: ClickHouse has no
// locks, but only one CREATE TABLE of a name succeeds.
const lockTable = "schema_migrations_lock"

// lockExpiry is the age at which a lock counts as left by a crash.
var lockExpiry = 2 * time.Minute

const (
	codeBadArguments = 36
	codeTableExists  = 57
	codeUnknownTable = 60
)

func (m *migrator) lock() error {
	for waiting := false; ; waiting = true {
		if m.renew != nil {
			m.renew()
		}
		err := m.exec("CREATE TABLE " + m.db + "." + lockTable + " (held UInt8) ENGINE = Memory")
		if !isCode(err, codeTableExists) {
			return err
		}
		if !waiting {
			slog.Info("waiting for the clickhouse migration lock", "table", m.db+"."+lockTable, "expiry", lockExpiry)
		}
		expired, err := m.pairs("SELECT name, toString(toUnixTimestamp(metadata_modification_time)) FROM system.tables WHERE database = ? AND name = ? AND metadata_modification_time < now() - ?",
			m.db, lockTable, int(lockExpiry.Seconds()))
		if err != nil {
			return err
		}
		if created, ok := expired[lockTable]; ok {
			if _, err := m.expireLock(created); err != nil {
				return err
			}
		}
		select {
		case <-time.After(200 * time.Millisecond):
		case <-m.ctx.Done():
			return fmt.Errorf("clickhouse: %s.%s is held by another instance, or left by a crash and expires %s after its creation: %w",
				m.db, lockTable, lockExpiry, m.ctx.Err())
		}
	}
}

// expireLock moves away the expired lock created at the given Unix time. Other
// instances may have seen the same lock expire, and by now one of them may hold
// a new one. All of them rename to the same name, which works only once; moved
// tells whether this call did it.
func (m *migrator) expireLock(created string) (moved bool, err error) {
	err = m.exec("RENAME TABLE " + m.db + "." + lockTable + " TO " + m.db + "." + lockTable + "_" + created)
	if isCode(err, codeTableExists) || isCode(err, codeUnknownTable) {
		return false, nil
	}
	if err == nil {
		slog.Warn("clickhouse migration lock expired, removed it", "table", m.db+"."+lockTable)
	}
	return err == nil, err
}

// dropLeftLocks removes the locks an interrupted start left behind, without
// holding the lock itself. While another instance holds it, the locks moved
// away must stay: they keep expireLock from moving the held one. That instance
// drops them.
func (m *migrator) dropLeftLocks() error {
	expired, err := m.pairs("SELECT name, if(metadata_modification_time < now() - ?, toString(toUnixTimestamp(metadata_modification_time)), '') FROM system.tables WHERE database = ? AND name = ?",
		int(lockExpiry.Seconds()), m.db, lockTable)
	if err != nil {
		return err
	}
	if created, ok := expired[lockTable]; ok {
		if created == "" {
			return nil
		}
		if moved, err := m.expireLock(created); !moved {
			return err
		}
	}
	return m.dropExpiredLocks()
}

// dropExpiredLocks runs once every migration is recorded: from then on an
// instance that still moves a newer lock away finds nothing to migrate.
func (m *migrator) dropExpiredLocks() error {
	old, err := m.pairs("SELECT name, engine FROM system.tables WHERE database = ? AND startsWith(name, ?)", m.db, lockTable+"_")
	if err != nil {
		return err
	}
	for name := range old {
		if err := m.exec("DROP TABLE IF EXISTS " + m.db + "." + name); err != nil {
			return err
		}
	}
	return nil
}

func isCode(err error, code int32) bool {
	var ex *ch.Exception
	return errors.As(err, &ex) && ex.Code == code
}

// unlock also runs when startup was cancelled.
func (m *migrator) unlock() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(m.ctx), 10*time.Second)
	defer cancel()
	if err := m.conn.Exec(ctx, "DROP TABLE IF EXISTS "+m.db+"."+lockTable); err != nil {
		slog.Warn("clickhouse migration lock not removed", "table", m.db+"."+lockTable, "err", err)
	}
}

func (m *migrator) pending() ([]migration, error) {
	applied, err := m.applied()
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, mg := range migrations {
		if !applied[mg.version] {
			out = append(out, mg)
		}
	}
	return out, nil
}

func (m *migrator) exec(stmt string) error {
	if err := m.conn.Exec(m.ctx, stmt); err != nil {
		return fmt.Errorf("clickhouse: %w", err)
	}
	return nil
}

func (m *migrator) alter(table, clause string) error {
	slog.Info("clickhouse schema change", "table", m.db+"."+table, "alter", clause)
	return m.exec("ALTER TABLE " + m.db + "." + table + " " + clause)
}

func (m *migrator) applied() (map[uint32]bool, error) {
	rows, err := m.conn.Query(m.ctx, "SELECT DISTINCT version FROM "+m.db+".schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("clickhouse: %w", err)
	}
	defer rows.Close()
	out := map[uint32]bool{}
	for rows.Next() {
		var v uint32
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// pairs returns name → value pairs of a system table query.
func (m *migrator) pairs(query string, args ...any) (map[string]string, error) {
	rows, err := m.conn.Query(m.ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("clickhouse: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// columnTypes returns the table's column types by name; empty if the table
// does not exist.
func (m *migrator) columnTypes(table string) (map[string]string, error) {
	return m.pairs("SELECT name, type FROM system.columns WHERE database = ? AND table = ?", m.db, table)
}

// dropColumn drops table.column if it exists with type typ.
func (m *migrator) dropColumn(table, column, typ string) error {
	cols, err := m.columnTypes(table)
	if err != nil || cols[column] != typ {
		return err
	}
	return m.alter(table, "DROP COLUMN "+column)
}

// reconcile creates t or adds its missing columns and indexes, checks the
// remaining columns and sets the deduplication window and the TTL. With
// keepTTL it leaves the TTL of an existing t alone and that of a new one
// pending.
func (m *migrator) reconcile(t schema.Table, ttlDays int, keepTTL bool) error {
	create := createTable(m.db, t, ttlDays)
	if keepTTL {
		create = PendingTTL(createTable(m.db, t, 0))
	}
	if err := m.exec(create); err != nil {
		return err
	}
	have, err := m.columnTypes(t.Name)
	if err != nil {
		return err
	}
	var errs []error
	pos := "FIRST"
	for _, c := range columns(reflect.TypeOf(t.Row).Elem()) {
		typ, ok := have[c.name]
		delete(have, c.name)
		switch {
		case !ok:
			errs = append(errs, m.alter(t.Name, "ADD COLUMN IF NOT EXISTS "+c.def()+" "+pos))
		case typ != c.typ:
			errs = append(errs, fmt.Errorf("clickhouse: %s.%s.%s is %s, want %s: needs a migration", m.db, t.Name, c.name, typ, c.typ))
		}
		pos = "AFTER " + c.name
	}
	for name, typ := range have {
		errs = append(errs, fmt.Errorf("clickhouse: %s.%s.%s (%s) is not in the schema: needs a migration", m.db, t.Name, name, typ))
	}
	idx, err := m.pairs("SELECT name, expr FROM system.data_skipping_indices WHERE database = ? AND table = ?", m.db, t.Name)
	if err != nil {
		return err
	}
	for _, col := range t.Indexes {
		if _, ok := idx["idx_"+col]; !ok {
			errs = append(errs, m.alter(t.Name, "ADD INDEX IF NOT EXISTS "+indexDef(col)))
		}
	}
	errs = append(errs, m.setDedupWindow(t.Name))
	if !keepTTL {
		errs = append(errs, m.setTTL(t.Name, "ts", ttlDays))
	}
	return errors.Join(errs...)
}

func (m *migrator) engine(table string) (string, error) {
	engine, _, err := m.engineComment(table)
	return engine, err
}

func (m *migrator) engineComment(table string) (engine, comment string, err error) {
	if err := m.conn.QueryRow(m.ctx, "SELECT engine_full, comment FROM system.tables WHERE database = ? AND name = ?", m.db, table).Scan(&engine, &comment); err != nil {
		return "", "", fmt.Errorf("clickhouse: %s.%s: %w", m.db, table, err)
	}
	return engine, comment, nil
}

// setDedupWindow leaves a window that is already set alone.
func (m *migrator) setDedupWindow(table string) error {
	engine, err := m.engine(table)
	if err != nil || strings.Contains(engine, "non_replicated_deduplication_window = ") {
		return err
	}
	return m.alter(table, fmt.Sprintf("MODIFY SETTING non_replicated_deduplication_window = %d", dedupWindow))
}

// ttlPending is the comment of a table created without a TTL by a start that
// may still fail or fall back to another configuration. It is in the database
// because the start that sets the TTL may be a later one.
const ttlPending = "omniel: TTL pending"

// PendingTTL makes a CREATE TABLE statement without a TTL leave the TTL of the
// table it creates pending until SetTTL or SetPendingTTL sets it.
func PendingTTL(createTable string) string {
	return createTable + "\nCOMMENT '" + ttlPending + "'"
}

// SetPendingTTL is SetTTL for a table whose TTL is pending; it leaves any
// other table alone.
func SetPendingTTL(ctx context.Context, conn driver.Conn, db, table, column string, ttlDays int) error {
	m := &migrator{ctx: ctx, conn: conn, db: db}
	engine, comment, err := m.engineComment(table)
	if err != nil || comment != ttlPending || strings.Contains(engine, " TTL ") {
		return err
	}
	return m.setTTL(table, column, ttlDays)
}

// SetTTL makes the rows of the existing table db.table expire ttlDays after
// column; 0 removes the TTL. A table that already has this TTL is left alone.
func SetTTL(ctx context.Context, conn driver.Conn, db, table, column string, ttlDays int) error {
	return (&migrator{ctx: ctx, conn: conn, db: db}).setTTL(table, column, ttlDays)
}

var ttlDaysRe = regexp.MustCompile(`TTL toDateTime\((\w+)\) \+ toIntervalDay\((\d+)\)`)

func (m *migrator) setTTL(table, column string, ttlDays int) error {
	engine, comment, err := m.engineComment(table)
	if err != nil {
		return err
	}
	settle := func() error {
		if comment != ttlPending {
			return nil
		}
		return m.alter(table, "MODIFY COMMENT ''")
	}
	cur := ttlDaysRe.FindStringSubmatch(engine)
	switch {
	case ttlDays == 0 && !strings.Contains(engine, " TTL "):
		return settle()
	case ttlDays == 0:
		err := m.alter(table, "REMOVE TTL")
		if isCode(err, codeBadArguments) {
			// Another instance may have removed the TTL since we read it.
			if engine, checkErr := m.engine(table); checkErr == nil && !strings.Contains(engine, " TTL ") {
				return nil
			}
		}
		return err
	case cur != nil && cur[1] == column && cur[2] == strconv.Itoa(ttlDays):
		return settle()
	}
	// Existing parts only get their TTL recalculated, not rewritten;
	// ttl_only_drop_parts then drops whole expired parts.
	if err := m.alter(table, "MODIFY SETTING materialize_ttl_recalculate_only = 1"); err != nil {
		return err
	}
	modify := fmt.Sprintf("MODIFY TTL toDateTime(%s) + INTERVAL %d DAY", column, ttlDays)
	if comment == ttlPending {
		modify += ", MODIFY COMMENT ''"
	}
	return m.alter(table, modify)
}
