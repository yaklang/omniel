package schema

import (
	"net/netip"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/shark"
)

// Mapper turns one worker core's events into rows. Requests wait for their
// responses and handshakes span several messages, so rows stay open until
// they complete, outlive Timeout (event time) or the open set reaches
// MaxOpen. A Mapper is not safe for concurrent use.
type Mapper struct {
	Timeout time.Duration
	MaxOpen int
	// Unmapped counts events that are not decoded messages, belong to
	// protocols without a table or lack usable endpoints; Overflow counts rows emitted early because the open
	// set was full.
	Unmapped, Overflow uint64

	emit    func(Row)
	open    map[openKey]openRow
	sweepAt int64
	last    int64
}

type openKey struct {
	table string
	cid   string
	id    uint64
}

type openRow struct {
	row  Row
	seen int64
}

// NewMapper returns a Mapper that hands finished rows to emit.
func NewMapper(emit func(Row)) *Mapper {
	return &Mapper{Timeout: time.Minute, MaxOpen: 1 << 16, emit: emit, open: map[openKey]openRow{}}
}

// Event maps one shark event. Rows never alias event memory.
func (m *Mapper) Event(e *shark.Event) {
	fn := protocols[e.Protocol]
	if fn == nil || e.Status != "decoded" {
		m.Unmapped++
		return
	}
	c := msg{m: m, e: e, ts: e.Timestamp.UnixNano()}
	if !c.endpoints() {
		m.Unmapped++
		return
	}
	m.last = c.ts
	if c.ts >= m.sweepAt {
		m.Expire(e.Timestamp)
	}
	fn(&c)
}

// Last is the timestamp of the most recent mapped event.
func (m *Mapper) Last() time.Time { return time.Unix(0, m.last) }

// Flow maps a closed-flow record.
func (m *Mapper) Flow(f *pipeline.FlowRecord) {
	src, _ := netip.ParseAddr(f.SrcIP)
	dst, _ := netip.ParseAddr(f.DstIP)
	m.emit(&Conn{
		Meta: Meta{
			TS: time.Unix(0, f.FirstSeenNs).UTC(), CommunityID: f.CommunityID,
			SrcIP: src, SrcPort: f.SrcPort, DstIP: dst, DstPort: f.DstPort, Transport: f.Transport,
		},
		DurationNs: f.LastSeenNs - f.FirstSeenNs, VLAN: f.VLAN,
		OrigPkts: f.Packets[0], RespPkts: f.Packets[1], OrigBytes: f.Bytes[0], RespBytes: f.Bytes[1],
		OrigFlags: f.TCPFlags[0], RespFlags: f.TCPFlags[1],
		CloseReason: f.CloseReason, AppProto: f.ApplicationProtocol,
	})
}

// Expire emits open rows last touched before now-Timeout.
func (m *Mapper) Expire(now time.Time) {
	limit := now.UnixNano() - int64(m.Timeout)
	for k, o := range m.open {
		if o.seen < limit {
			delete(m.open, k)
			m.emit(o.row)
		}
	}
	m.sweepAt = now.UnixNano() + int64(time.Second)
}

// Close emits every open row.
func (m *Mapper) Close() {
	for k, o := range m.open {
		delete(m.open, k)
		m.emit(o.row)
	}
}

// msg is the per-event mapping context handed to protocol functions.
type msg struct {
	m    *Mapper
	e    *shark.Event
	ts   int64
	meta Meta
}

func (c *msg) endpoints() bool {
	src, err1 := netip.ParseAddrPort(c.e.Source)
	dst, err2 := netip.ParseAddrPort(c.e.Destination)
	if err1 != nil || err2 != nil {
		return false
	}
	cid := pipeline.CommunityID(c.e.Transport, src.Addr(), dst.Addr(), src.Port(), dst.Port())
	if cid == "" {
		return false
	}
	c.meta = Meta{
		TS:          c.e.Timestamp.UTC(),
		CommunityID: cid,
		SrcIP:       src.Addr(), SrcPort: src.Port(),
		DstIP: dst.Addr(), DstPort: dst.Port(),
		Transport: c.e.Transport,
	}
	return true
}

// visit runs fn on the event's borrowed field tree; fn does not run when
// shark has none (context required, incomplete or malformed messages).
// The tree is only valid inside fn: rows keep values through own.
func (c *msg) visit(fn func(f map[string]any)) {
	c.e.VisitFields(func(f map[string]any) error {
		fn(f)
		return nil
	})
}

// reply is Meta for a row seen first through a reply: endpoints swapped so
// src stays the requester.
func (c *msg) reply() Meta {
	r := c.meta
	r.SrcIP, r.DstIP, r.SrcPort, r.DstPort = r.DstIP, r.SrcIP, r.DstPort, r.SrcPort
	return r
}

// client is Meta oriented by shark's direction: direction 0 is the
// connection's first observed endpoint.
func (c *msg) client() Meta {
	if c.e.Direction == 1 {
		return c.reply()
	}
	return c.meta
}

// take removes and returns the open row of this connection with the given
// table and id.
func (c *msg) take(table string, id uint64) Row {
	k := openKey{table, c.meta.CommunityID, id}
	o, ok := c.m.open[k]
	if !ok {
		return nil
	}
	delete(c.m.open, k)
	return o.row
}

// keep leaves r open under id.
func (c *msg) keep(id uint64, r Row) {
	if len(c.m.open) >= c.m.MaxOpen {
		c.m.Overflow++
		c.m.emit(r)
		return
	}
	c.m.open[openKey{r.Table(), c.meta.CommunityID, id}] = openRow{r, c.ts}
}

func (c *msg) emit(r Row) { c.m.emit(r) }

func (c *msg) since(r Row) int64 { return c.ts - r.meta().TS.UnixNano() }
