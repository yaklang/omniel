package clickhouse

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/yaklang/omniel/internal/schema"
)

var (
	timeType = reflect.TypeOf(time.Time{})
	addrType = reflect.TypeOf(netip.Addr{})
)

type column struct{ name, typ string }

// def is the column definition used by CREATE TABLE and ADD COLUMN.
func (c column) def() string {
	codec := "ZSTD(1)"
	if c.name == "ts" {
		codec = "Delta, ZSTD(1)"
	}
	return fmt.Sprintf("%s %s CODEC(%s)", c.name, c.typ, codec)
}

// columns lists a row struct's columns in field order, embedded structs
// inline.
func columns(t reflect.Type) []column {
	var out []column
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous {
			out = append(out, columns(f.Type)...)
			continue
		}
		typ := f.Tag.Get("type")
		if typ == "" {
			typ = chType(f.Type)
		}
		out = append(out, column{f.Tag.Get("ch"), typ})
	}
	return out
}

// Columns lists the names and types of t's columns.
func Columns(t schema.Table) [][2]string {
	var out [][2]string
	for _, c := range columns(reflect.TypeOf(t.Row).Elem()) {
		out = append(out, [2]string{c.name, c.typ})
	}
	return out
}

func chType(t reflect.Type) string {
	switch t {
	case timeType:
		return "DateTime64(9, 'UTC')"
	case addrType:
		return "IPv6"
	}
	switch t.Kind() {
	case reflect.String:
		return "String"
	case reflect.Bool:
		return "Bool"
	case reflect.Slice:
		return "Array(" + chType(t.Elem()) + ")"
	}
	// int8..uint64 map onto Int8..UInt64.
	name := t.Kind().String()
	if strings.HasPrefix(name, "u") {
		return "UInt" + name[4:]
	}
	return "Int" + name[3:]
}

// indexDef is the bloom filter skip index on col.
func indexDef(col string) string {
	return fmt.Sprintf("idx_%s %s TYPE bloom_filter(0.01) GRANULARITY 4", col, col)
}

// dedupWindow is how many recent inserted blocks a table remembers by
// deduplication token. It outlasts the retries of an insert at tens of
// inserts per second.
const dedupWindow = 10000

// createTable returns the CREATE TABLE IF NOT EXISTS statement of t.
// ttlDays 0 keeps data forever.
func createTable(db string, t schema.Table, ttlDays int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CREATE TABLE IF NOT EXISTS %s.%s (\n", db, t.Name)
	for _, c := range columns(reflect.TypeOf(t.Row).Elem()) {
		fmt.Fprintf(&b, "  %s,\n", c.def())
	}
	for _, col := range t.Indexes {
		fmt.Fprintf(&b, "  INDEX %s,\n", indexDef(col))
	}
	s := strings.TrimSuffix(b.String(), ",\n")
	s += fmt.Sprintf("\n) ENGINE = MergeTree\nPARTITION BY toDate(ts)\nORDER BY (toStartOfHour(ts), %s, ts)\n", strings.Join(t.SortKey, ", "))
	if ttlDays > 0 {
		s += fmt.Sprintf("TTL toDateTime(ts) + INTERVAL %d DAY\n", ttlDays)
	}
	return s + fmt.Sprintf("SETTINGS ttl_only_drop_parts = 1, non_replicated_deduplication_window = %d", dedupWindow)
}
