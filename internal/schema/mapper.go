package schema

import (
	"net/netip"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

// defaultMaxOpenBytes bounds the string and slice payload held across open
// rows on one core so large requests emit early instead of growing without limit.
const defaultMaxOpenBytes = 32 << 20

// Mapper turns one worker core's events into rows. Requests wait for their
// responses and handshakes span several messages, so rows stay open until
// they complete, outlive Timeout (event time) or the open set reaches
// MaxOpen or its byte budget. A Mapper is not safe for concurrent use.
type Mapper struct {
	Timeout time.Duration
	MaxOpen int
	// ProtocolEventsPerSec caps protocol_events rows, the decoded messages
	// of protocols without a table, per protocol and second of event time;
	// 0 leaves them out.
	ProtocolEventsPerSec int
	// Unmapped counts events that yield no row: Undecoded ones (not
	// decoded messages), Limited ones (over ProtocolEventsPerSec), those of
	// protocols without a table while protocol_events is off and those
	// lacking IP endpoints. Overflow counts rows emitted early because the
	// open set was full.
	Unmapped, Undecoded, Limited, Overflow uint64

	emit         func(Row)
	open         map[openKey]openRow
	openBytes    int
	maxOpenBytes int
	rate         map[string]*rateWindows
	sweepAt      int64 // event time of the next sweep; never moves back
	events       int   // since the last sweep
	peak         int   // most rows ever open: what a sweep costs, as maps do not shrink
	last         int64
}

// rateWindows counts a protocol's rows per second, indexed by the second
// modulo its length. Event time is only ordered within a session, so earlier
// seconds keep their counts.
type rateWindows [1024]struct {
	sec int64
	n   int
}

type openKey struct {
	table  string
	domain pcaputil.CaptureDomain // the same tuple in another VLAN or tunnel is another connection
	cid    string
	id     uint64
}

type openRow struct {
	row   Row
	seen  int64
	bytes int
}

// NewMapper returns a Mapper that hands finished rows to emit.
func NewMapper(emit func(Row)) *Mapper {
	return &Mapper{
		Timeout:      time.Minute,
		MaxOpen:      1 << 16,
		maxOpenBytes: defaultMaxOpenBytes,
		emit:         emit,
		open:         map[openKey]openRow{},
		rate:         map[string]*rateWindows{},
	}
}

// Event maps one shark event. Rows never alias event memory.
func (m *Mapper) Event(e *shark.Event) {
	if e.Status != "decoded" {
		m.Unmapped++
		m.Undecoded++
		return
	}
	c := msg{m: m, e: e, ts: e.Timestamp.UnixNano()}
	fn, table := protocols[e.Protocol]
	if !table {
		if !m.admit(e.Protocol, c.ts) {
			m.Unmapped++
			return
		}
		fn = mapProtocolEvent
	}
	if c.endpoints(); table && !c.ip {
		m.Unmapped++
		return
	}
	m.last = c.ts
	m.events++
	// Time more than Timeout behind the last sweep has moved back. It may
	// do so for some sessions only, so these sweeps are paid for by events:
	// at most two rows each.
	if c.ts >= m.sweepAt || c.ts < m.sweepAt-int64(m.Timeout) && 2*m.events >= m.peak {
		m.Expire(e.Timestamp)
	}
	fn(&c)
}

// admit reports whether a protocol_events row of proto fits this second.
func (m *Mapper) admit(proto string, ts int64) bool {
	if m.ProtocolEventsPerSec <= 0 {
		return false
	}
	ws := m.rate[proto]
	if ws == nil {
		ws = new(rateWindows)
		m.rate[proto] = ws
	}
	sec := ts / int64(time.Second)
	w := &ws[uint64(sec)%uint64(len(ws))]
	if w.sec != sec {
		w.sec, w.n = sec, 0
	}
	if w.n >= m.ProtocolEventsPerSec {
		m.Limited++
		return false
	}
	w.n++
	return true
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
			SrcIP: src, SrcPort: f.SrcPort, DstIP: dst, DstPort: f.DstPort, Transport: pipeline.CanonicalTransport(f.Transport),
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
			m.openBytes -= o.bytes
			m.emit(o.row)
		}
	}
	if len(m.open) == 0 {
		m.openBytes = 0
	}
	m.sweepAt = max(m.sweepAt, now.UnixNano()+int64(time.Second))
	m.events = 0
}

// Close emits every open row.
func (m *Mapper) Close() {
	for k, o := range m.open {
		delete(m.open, k)
		m.emit(o.row)
	}
	m.openBytes = 0
}

// msg is the per-event mapping context handed to protocol functions.
type msg struct {
	m    *Mapper
	e    *shark.Event
	ts   int64
	meta Meta
	ip   bool // both endpoints are IP addresses
}

// endpoints fills meta. Endpoints without a port (ARP, ICMP) get port 0
// and no Community ID unless the transport has one; non-IP endpoints
// (Ethernet) are ::.
func (c *msg) endpoints() {
	src, ok1 := addrPort(c.e.Source)
	dst, ok2 := addrPort(c.e.Destination)
	c.ip = ok1 && ok2
	c.meta = Meta{
		TS:          c.e.Timestamp.UTC(),
		CommunityID: pipeline.CommunityID(c.e.Transport, src.Addr(), dst.Addr(), src.Port(), dst.Port()),
		SrcIP:       src.Addr(), SrcPort: src.Port(),
		DstIP: dst.Addr(), DstPort: dst.Port(),
		Transport: c.e.Transport, Encapsulation: pipeline.Encapsulation(c.e),
	}
}

func addrPort(s string) (netip.AddrPort, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 0), true
	}
	return netip.AddrPortFrom(netip.IPv6Unspecified(), 0), false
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
	k := openKey{table, c.e.Domain, c.meta.CommunityID, id}
	o, ok := c.m.open[k]
	if !ok {
		return nil
	}
	delete(c.m.open, k)
	c.m.openBytes -= o.bytes
	return o.row
}

// keep leaves r open under id.
func (c *msg) keep(id uint64, r Row) {
	k := openKey{r.Table(), c.e.Domain, c.meta.CommunityID, id}
	size := rowBytes(r)
	prev := c.m.open[k]
	nextBytes := c.m.openBytes - prev.bytes + size
	if len(c.m.open) >= c.m.MaxOpen || (c.m.maxOpenBytes > 0 && nextBytes > c.m.maxOpenBytes) {
		c.m.Overflow++
		c.m.emit(r)
		return
	}
	c.m.open[k] = openRow{row: r, seen: c.ts, bytes: size}
	c.m.openBytes = nextBytes
	c.m.peak = max(c.m.peak, len(c.m.open))
}

func rowBytes(r Row) int {
	mt := r.meta()
	n := len(mt.CommunityID) + len(mt.Transport) + len(mt.Encapsulation)
	switch v := r.(type) {
	case *HTTP:
		n += len(v.Method) + len(v.Host) + len(v.URI) + len(v.Version) +
			len(v.UserAgent) + len(v.Referrer) + len(v.ReqContentType) +
			len(v.StatusMsg) + len(v.RespContentType) + len(v.Server) + len(v.Location) + len(v.ForwardedFor)
	case *DNS:
		n += len(v.Query) + sliceBytes(v.Answers) + len(v.AnswerTypes)*2 + len(v.TTLs)*4
	case *TLS:
		n += len(v.SNI) + len(v.ALPN) + sliceBytes(v.ALPNOffered) +
			len(v.JA3) + len(v.JA3S) + len(v.JA4) +
			len(v.Subject) + len(v.Issuer) + len(v.Serial) + len(v.CertSHA256) +
			sliceBytes(v.SAN)
	case *SSH:
		n += len(v.Client) + len(v.Server) + len(v.KexAlg) + len(v.HostKeyAlg) +
			len(v.CipherC2S) + len(v.CipherS2C) + len(v.MACC2S) + len(v.MACS2C) + len(v.HostKeyFP)
	case *Kerberos:
		n += len(v.Request) + len(v.Reply) + len(v.Client) + len(v.Realm) + len(v.Service) +
			(len(v.ReqETypes)+len(v.RepETypes))*4
	case *LDAP:
		n += len(v.Opcode) + len(v.Object) + len(v.SASLMech) + len(v.Filter) + len(v.Diagnostic)
	case *MySQL:
		n += len(v.Command) + len(v.Arg) + len(v.ServerVersion) + len(v.ErrorMsg)
	case *PostgreSQL:
		n += len(v.Message) + len(v.Query) + len(v.User) + len(v.Database) +
			len(v.Application) + len(v.AuthMethod) + len(v.Statement) +
			len(v.Command) + len(v.ErrorCode) + len(v.ErrorMsg)
	case *QUIC:
		n += len(v.SNI) + sliceBytes(v.ALPN) + len(v.JA3) + len(v.JA3S) + len(v.JA4) + len(v.DCID) + len(v.SCID)
	case *DCERPC:
		n += len(v.Request) + len(v.Reply) + len(v.Interface)
	}
	return n
}

func sliceBytes(ss []string) int {
	n := 0
	for _, s := range ss {
		n += len(s)
	}
	return n
}

func (c *msg) emit(r Row) { c.m.emit(r) }

func (c *msg) since(r Row) int64 { return c.ts - r.meta().TS.UnixNano() }
