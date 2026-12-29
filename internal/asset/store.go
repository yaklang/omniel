package asset

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// Table is an asset table's name, sorting key and columns (name, type).
type Table struct {
	Name    string
	Columns [][2]string
	sortKey string
}

var stringSet = fmt.Sprintf("SimpleAggregateFunction(groupUniqArrayArray(%d), Array(String))", maxValues)

const (
	minTime = "SimpleAggregateFunction(min, DateTime64(3, 'UTC'))"
	maxTime = "SimpleAggregateFunction(max, DateTime64(3, 'UTC'))"
	counter = "SimpleAggregateFunction(sum, UInt64)"
)

// Tables lists the asset tables in creation order.
var Tables = []Table{
	{"assets", [][2]string{
		{"ip", "IPv6"},
		{"first_seen", minTime},
		{"last_seen", maxTime},
		{"macs", stringSet},
		{"hostnames", stringSet},
		{"os_hints", stringSet},
		{"ics", stringSet},
		{"identity", stringSet},
		{"vlans", fmt.Sprintf("SimpleAggregateFunction(groupUniqArrayArray(%d), Array(UInt16))", maxValues)},
		{"flows", counter},
		{"packets_out", counter},
		{"packets_in", counter},
		{"bytes_out", counter},
		{"bytes_in", counter},
	}, "ip"},
	{"asset_services", [][2]string{
		{"ip", "IPv6"},
		{"transport", "LowCardinality(String)"},
		{"port", "UInt16"},
		{"first_seen", minTime},
		{"last_seen", maxTime},
		{"protocols", stringSet},
		{"software", stringSet},
		{"flows", counter},
	}, "(ip, transport, port)"},
	{"asset_subdevices", [][2]string{
		{"ip", "IPv6"},
		{"network", "UInt16"},
		{"mac", "String"},
		{"first_seen", minTime},
		{"last_seen", maxTime},
		{"identity", stringSet},
	}, "(ip, network, mac)"},
}

// DDL returns the statements creating the asset tables in db, and adding
// the columns later versions introduced to tables an older omniel created.
// Every insert is a delta; AggregatingMergeTree merges the rows of one key,
// so reads use FINAL. ttlDays 0 keeps assets forever, otherwise rows last
// seen longer ago expire.
func DDL(db string, ttlDays int) []string {
	ttl := ""
	if ttlDays > 0 {
		ttl = fmt.Sprintf("\nTTL toDateTime(last_seen) + INTERVAL %d DAY", ttlDays)
	}
	out := []string{"CREATE DATABASE IF NOT EXISTS " + db}
	for _, t := range Tables {
		var cols []string
		for _, c := range t.Columns {
			cols = append(cols, "  "+c[0]+" "+c[1])
		}
		out = append(out, "CREATE TABLE IF NOT EXISTS "+db+"."+t.Name+" (\n"+strings.Join(cols, ",\n")+
			"\n) ENGINE = AggregatingMergeTree\nORDER BY "+t.sortKey+ttl)
	}
	return append(out, "ALTER TABLE "+db+".assets ADD COLUMN IF NOT EXISTS identity "+stringSet+" AFTER ics")
}

// Store reads and writes the asset tables.
type Store struct {
	conn        driver.Conn
	db          string
	probePrefix string
	query       queryRows
}

func (s *Store) insert(ctx context.Context, hosts []*Host, svcs []*Service) error {
	if len(hosts) > 0 {
		b, err := s.conn.PrepareBatch(ctx, "INSERT INTO "+s.db+".assets")
		if err != nil {
			return err
		}
		for _, h := range hosts {
			if err := b.AppendStruct(h); err != nil {
				b.Abort()
				return err
			}
		}
		if err := b.Send(); err != nil {
			return err
		}
	}
	if len(svcs) == 0 {
		return nil
	}
	b, err := s.conn.PrepareBatch(ctx, "INSERT INTO "+s.db+".asset_services")
	if err != nil {
		return err
	}
	for _, v := range svcs {
		if err := b.AppendStruct(v); err != nil {
			b.Abort()
			return err
		}
	}
	return b.Send()
}

// Filter selects assets. Zero values match everything.
type Filter struct {
	Probe   string // exact probe name on the manager
	Network string // CIDR or single address
	Service string // port number or application protocol
	ICS     bool   // only hosts with an industrial protocol role
	Query   string // substring of an address, host name, MAC or identity fact
	Limit   int
	Offset  int
}

// List returns one page of assets, most recently seen first, and the
// total number matching f.
func (s *Store) List(ctx context.Context, f Filter) ([]HostRow, int, error) {
	where, params, err := f.where(s)
	if err != nil {
		return nil, 0, err
	}
	var total []struct {
		N uint64 `ch:"n"`
	}
	from := " FROM " + s.db + ".assets FINAL" + where
	if err := s.selectRows(ctx, "SELECT count() AS n"+from, params, &total); err != nil {
		return nil, 0, err
	}
	if len(total) == 0 || total[0].N == 0 {
		return nil, 0, nil
	}
	var hosts []HostRow
	source := s.sourceColumn()
	q := "SELECT *" + source + from + " ORDER BY last_seen DESC, ip" + source + " LIMIT {page_limit:UInt64} OFFSET {page_offset:UInt64}"
	params["page_limit"], params["page_offset"] = strconv.Itoa(f.Limit), strconv.Itoa(f.Offset)
	if err := s.selectRows(ctx, q, params, &hosts); err != nil {
		return nil, 0, err
	}
	for i := range hosts {
		hosts[i].IP = hosts[i].IP.Unmap()
	}
	return hosts, int(total[0].N), nil
}

func (f Filter) where(s *Store) (string, map[string]string, error) {
	var conds []string
	params := make(map[string]string)
	if s.probePrefix != "" && f.Probe != "" {
		conds = append(conds, "_database = {probe:String}")
		params["probe"] = s.probePrefix + f.Probe
	}
	if f.Network != "" {
		lo, hi, err := addrRange(f.Network)
		if err != nil {
			return "", nil, err
		}
		conds = append(conds, "ip BETWEEN {lo:IPv6} AND {hi:IPv6}")
		params["lo"], params["hi"] = lo, hi
	}
	if f.Service != "" {
		cond := "has(protocols, {service:String})"
		if isPort(f.Service) {
			cond = "port = {service:UInt16}"
		}
		if params["probe"] != "" {
			cond += " AND _database = {probe:String}"
		}
		key := "ip" + s.sourceColumn()
		conds = append(conds, "("+key+") IN (SELECT "+key+" FROM "+s.db+".asset_services FINAL WHERE "+cond+")")
		params["service"] = f.Service
	}
	if f.ICS {
		conds = append(conds, "notEmpty(ics)")
	}
	if f.Query != "" {
		// A router matches on the identity of the devices behind it too.
		key := "ip" + s.sourceColumn()
		identity := "identity"
		if s.probePrefix != "" {
			// The fleet table lacks the column while a probe's table does. The
			// other columns may hold bytes that are not UTF-8.
			identity = "JSONExtract(toValidUTF8(formatRowNoNewline('JSONEachRow', *)), 'identity', 'Array(String)')"
		}
		conds = append(conds, "(positionCaseInsensitive(replaceOne(IPv6NumToString(ip), '::ffff:', ''), {q:String}) > 0"+
			" OR arrayExists(x -> positionCaseInsensitive(x, {q:String}) > 0, arrayConcat(hostnames, macs, "+identity+"))"+
			" OR ("+key+") IN (SELECT "+key+" FROM "+s.db+".asset_subdevices FINAL"+
			" WHERE arrayExists(x -> positionCaseInsensitive(x, {q:String}) > 0, identity)))")
		params["q"] = f.Query
	}
	if len(conds) == 0 {
		return "", params, nil
	}
	return " WHERE " + strings.Join(conds, " AND "), params, nil
}

// ErrFilter reports a malformed filter value.
var ErrFilter = errors.New("invalid asset filter")

// addrRange returns the first and last address of a CIDR or single
// address, IPv4 as IPv4-mapped IPv6 like the ip column.
func addrRange(s string) (lo, hi string, err error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return "", "", fmt.Errorf("%w: network %q is not a CIDR or address", ErrFilter, s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	bits, b := p.Bits(), p.Addr().As16()
	if p.Addr().Is4() {
		bits += 96
	}
	h := b
	for i := bits; i < 128; i++ {
		h[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom16(b).String(), netip.AddrFrom16(h).String(), nil
}

func isPort(s string) bool {
	_, err := strconv.ParseUint(s, 10, 16)
	return err == nil
}

// Services returns the services of exactly the hosts on this page.
func (s *Store) Services(ctx context.Context, hosts []HostRow) ([]ServiceRow, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	in, params := s.hostsIn(hosts)
	var out []ServiceRow
	source := s.sourceColumn()
	q := "SELECT *" + source + " FROM " + s.db + ".asset_services FINAL WHERE " + in + " ORDER BY ip, transport, port"
	if err := s.selectRows(ctx, q, params, &out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].IP = out[i].IP.Unmap()
	}
	return out, nil
}

// hostsIn returns the condition selecting rows of exactly these hosts, by
// address and, on the manager, by probe database.
func (s *Store) hostsIn(hosts []HostRow) (string, map[string]string) {
	keys := make([]string, len(hosts))
	params := make(map[string]string)
	for i, h := range hosts {
		n := strconv.Itoa(i)
		params["ip"+n] = h.IP.String()
		keys[i] = "{ip" + n + ":IPv6}"
		if s.probePrefix != "" {
			params["db"+n] = h.Database
			keys[i] = "(" + keys[i] + ", {db" + n + ":String})"
		}
	}
	return "(ip" + s.sourceColumn() + ") IN (" + strings.Join(keys, ", ") + ")", params
}
