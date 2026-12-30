// Package asset builds a passive asset inventory from shark events, closed
// flows and TCP handshakes. Each capture core aggregates into its own shard;
// Drain swaps the shards out and merges them. The ClickHouse tables are
// AggregatingMergeTree, so every drain is inserted as a delta and the
// database merges it with what it already holds: memory is bounded by the
// activity of one flush interval, not by the inventory.
package asset

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/pipeline"
)

// maxValues, maxValueBytes and maxSetBytes cap every set column in memory
// (maxValues also caps ClickHouse arrays).
const (
	maxValues     = 16
	maxValueBytes = 256
	maxSetBytes   = 1024
)

// Host is one asset, keyed by IP address. VLANs are an attribute: shark
// events carry none and TCP flow records report 0, so keying by VLAN would
// split hosts.
type Host struct {
	IP         netip.Addr `ch:"ip"`
	FirstSeen  time.Time  `ch:"first_seen" json:"first_seen"`
	LastSeen   time.Time  `ch:"last_seen" json:"last_seen"`
	MACs       []string   `ch:"macs"`
	Hostnames  []string   `ch:"hostnames"`
	OSHints    []string   `ch:"os_hints" json:"os_hints"`
	ICS        []string   `ch:"ics"`
	Identity   []string   `ch:"identity"` // see identity.go
	VLANs      []uint16   `ch:"vlans"`
	Flows      uint64     `ch:"flows"`
	PacketsOut uint64     `ch:"packets_out" json:"packets_out"`
	PacketsIn  uint64     `ch:"packets_in" json:"packets_in"`
	BytesOut   uint64     `ch:"bytes_out" json:"bytes_out"`
	BytesIn    uint64     `ch:"bytes_in" json:"bytes_in"`
}

// Service is a port a host answered on.
type Service struct {
	IP        netip.Addr `ch:"ip"`
	Transport string     `ch:"transport"`
	Port      uint16     `ch:"port"`
	FirstSeen time.Time  `ch:"first_seen" json:"first_seen"`
	LastSeen  time.Time  `ch:"last_seen" json:"last_seen"`
	Protocols []string   `ch:"protocols"`
	Software  []string   `ch:"software"`
	Flows     uint64     `ch:"flows"`
}

type serviceKey struct {
	ip        netip.Addr
	transport string
	port      uint16
}

// Config bounds the collector.
type Config struct {
	Cores int // worker cores calling the sink [1]
	// Networks limits the inventory to these prefixes; empty means every
	// unicast address. The broadcast address of an IPv4 prefix is left out.
	Networks []netip.Prefix
	// Only configured DHCP peers may confirm leases for other addresses.
	TrustedDHCPServers []netip.Addr
	TrustedDHCPRelays  []netip.Addr
	// MaxHosts bounds hosts and services each core buffers between drains
	// [65536]; updates for further keys are dropped and counted.
	MaxHosts int
}

// Collector aggregates observations per core.
type Collector struct {
	cfg     Config
	shards  []*shard
	dropped atomic.Uint64

	dhcpMu sync.Mutex
	dhcp   map[dhcpKey]dhcpClient // Drain drops those older than dhcpTTL

	s7Mu    sync.Mutex
	s7      map[s7Key]s7Pending // Drain drops those older than s7TTL
	s7Count atomic.Uint64
}

type dhcpKey struct {
	mac [6]byte
	xid uint32
}

// dhcpTTL is how long a client's message waits for the server's ACK.
const dhcpTTL = 30 * time.Second

type dhcpLease struct {
	ip, server, relay netip.Addr
}

type dhcpClient struct {
	lease                   dhcpLease
	name, vendor, fqdn, prl string
	seen                    time.Time
}

func (c *Collector) dhcpPending(k dhcpKey, v dhcpClient) {
	v.name, v.vendor = clip(v.name), clip(v.vendor)
	v.fqdn, v.prl = exactWithin(v.fqdn, maxValueBytes), exactWithin(v.prl, maxValueBytes)
	v.seen = time.Now()
	c.dhcpMu.Lock()
	if _, ok := c.dhcp[k]; ok || len(c.dhcp) < c.cfg.MaxHosts {
		c.dhcp[k] = v
	}
	c.dhcpMu.Unlock()
}

func (c *Collector) dhcpTake(k dhcpKey, lease dhcpLease) (dhcpClient, bool) {
	c.dhcpMu.Lock()
	defer c.dhcpMu.Unlock()
	v, ok := c.dhcp[k]
	// INIT-REBOOT and REBINDING requests leave the choice of server open.
	if !ok || v.lease.ip != lease.ip || v.lease.relay != lease.relay ||
		(v.lease.server.IsValid() && v.lease.server != lease.server) {
		return dhcpClient{}, false
	}
	delete(c.dhcp, k)
	return v, time.Since(v.seen) <= dhcpTTL
}

type s7Key struct {
	domain       pcaputil.CaptureDomain
	cli, srv     netip.Addr
	cport, sport uint16
}

// s7TTL is how long an S7 connection request waits for the PLC's answer.
const s7TTL = 30 * time.Second

type s7Pending struct {
	role      string
	tcpFlowID uint64
	seen      time.Time
}

func normalizeDomain(d pcaputil.CaptureDomain) pcaputil.CaptureDomain {
	if d.Encapsulation == "" {
		d.Encapsulation = "/"
	}
	return d
}

func (c *Collector) s7Pend(k s7Key, role string, tcpFlowID uint64) {
	if !c.tracked(k.srv) || role == "" {
		return
	}
	c.s7Mu.Lock()
	if _, ok := c.s7[k]; ok || len(c.s7) < c.cfg.MaxHosts {
		c.s7[k] = s7Pending{role: role, tcpFlowID: tcpFlowID, seen: time.Now()}
		c.s7Count.Store(uint64(len(c.s7)))
	}
	c.s7Mu.Unlock()
}

func (c *Collector) s7Take(k s7Key, tcpFlowID uint64) string {
	c.s7Mu.Lock()
	defer c.s7Mu.Unlock()
	v, ok := c.s7[k]
	if !ok {
		return ""
	}
	if tcpFlowID != 0 && v.tcpFlowID != 0 && v.tcpFlowID != tcpFlowID {
		if tcpFlowID > v.tcpFlowID {
			delete(c.s7, k)
			c.s7Count.Store(uint64(len(c.s7)))
		}
		return ""
	}
	delete(c.s7, k)
	c.s7Count.Store(uint64(len(c.s7)))
	if time.Since(v.seen) > s7TTL {
		return ""
	}
	return v.role
}

// CloseTCPFlow removes any pending S7 connection request owned by the closed
// TCP flow. Ownership requires the full capture domain and exact TCP stream
// generation so a closing flow in another encapsulation or generation cannot
// clear an active connection's pending role.
func (c *Collector) CloseTCPFlow(_ int, f pipeline.TCPFlowClose) {
	if f.TCPFlowID == 0 || c.s7Count.Load() == 0 || !f.SrcIP.IsValid() || !f.DstIP.IsValid() {
		return
	}
	a, b := f.SrcIP.Unmap(), f.DstIP.Unmap()
	d := normalizeDomain(f.Domain)
	c.s7Mu.Lock()
	for _, k := range [2]s7Key{
		{domain: d, cli: a, srv: b, cport: f.SrcPort, sport: f.DstPort},
		{domain: d, cli: b, srv: a, cport: f.DstPort, sport: f.SrcPort},
	} {
		if v, ok := c.s7[k]; ok && v.tcpFlowID == f.TCPFlowID {
			delete(c.s7, k)
		}
	}
	c.s7Count.Store(uint64(len(c.s7)))
	c.s7Mu.Unlock()
}

var _ pipeline.TCPFlowCloseSink = (*Collector)(nil)

type shard struct {
	mu    sync.Mutex
	hosts map[netip.Addr]*Host
	svcs  map[serviceKey]*Service
	subs  map[subKey]*SubDevice
}

func NewCollector(cfg Config) *Collector {
	if cfg.Cores <= 0 {
		cfg.Cores = 1
	}
	if cfg.MaxHosts <= 0 {
		cfg.MaxHosts = 1 << 16
	}
	c := &Collector{cfg: cfg, dhcp: map[dhcpKey]dhcpClient{}, s7: map[s7Key]s7Pending{}}
	for range cfg.Cores {
		c.shards = append(c.shards, newShard())
	}
	return c
}

func newShard() *shard {
	return &shard{hosts: map[netip.Addr]*Host{}, svcs: map[serviceKey]*Service{}, subs: map[subKey]*SubDevice{}}
}

// Dropped counts updates lost to MaxHosts.
func (c *Collector) Dropped() uint64 { return c.dropped.Load() }

// shard returns core's shard locked; out-of-range cores share the last one.
func (c *Collector) lock(core int) *shard {
	s := c.shards[min(max(core, 0), len(c.shards)-1)]
	s.mu.Lock()
	return s
}

var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func (c *Collector) tracked(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip == broadcast {
		return false
	}
	if len(c.cfg.Networks) == 0 {
		return true
	}
	for _, p := range c.cfg.Networks {
		if p.Contains(ip) {
			return !ip.Is4() || p.Bits() > 30 || ip != lastAddr(p)
		}
	}
	return false
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	v := binary.BigEndian.Uint32(a[:]) | (1<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// host returns the shard's entry for ip seen from..to (Unix ns), nil when
// ip is not tracked or the shard is full. Runs under s.mu.
func (c *Collector) host(s *shard, ip netip.Addr, from, to int64) *Host {
	ip = ip.Unmap()
	if !c.tracked(ip) {
		return nil
	}
	h := s.hosts[ip]
	if h == nil {
		if len(s.hosts) >= c.cfg.MaxHosts {
			c.dropped.Add(1)
			return nil
		}
		h = &Host{IP: ip}
		s.hosts[ip] = h
	}
	h.FirstSeen, h.LastSeen = span(h.FirstSeen, h.LastSeen, from, to)
	return h
}

// service returns the entry for a port of a host already returned by host.
func (c *Collector) service(s *shard, h *Host, transport string, port uint16, from, to int64) *Service {
	k := serviceKey{h.IP, transport, port}
	v := s.svcs[k]
	if v == nil {
		if len(s.svcs) >= c.cfg.MaxHosts {
			c.dropped.Add(1)
			return nil
		}
		v = &Service{IP: h.IP, Transport: transport, Port: port}
		s.svcs[k] = v
	}
	v.FirstSeen, v.LastSeen = span(v.FirstSeen, v.LastSeen, from, to)
	return v
}

func span(first, last time.Time, from, to int64) (time.Time, time.Time) {
	f, l := time.Unix(0, from).UTC(), time.Unix(0, to).UTC()
	if first.IsZero() || f.Before(first) {
		first = f
	}
	if l.After(last) {
		last = l
	}
	return first, last
}

func clip(s string) string {
	return strings.Clone(strings.TrimSpace(truncateUTF8(strings.TrimSpace(s), maxValueBytes)))
}

func exactWithin(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxBytes {
		return ""
	}
	return strings.Clone(s)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && maxBytes-n < utf8.UTFMax && !utf8.RuneStart(s[n]) {
		n--
	}
	if n > 0 && utf8.ValidString(s[:n]) {
		return s[:n]
	}
	out := 0
	for i, r := range s {
		if r == utf8.RuneError && !utf8.ValidString(s[i:min(i+utf8.UTFMax, len(s))]) {
			break
		}
		size := utf8.RuneLen(r)
		if i+size > maxBytes {
			break
		}
		out = i + size
	}
	return s[:out]
}

// addBounded appends v to a capped set unless an equal value (case-insensitive)
// is present. Values longer than maxBytes are truncated on a UTF-8 boundary
// when truncate is true, or skipped when false. The set stays within
// maxSetBytes. v may be borrowed; the set keeps a copy.
func addBounded(set []string, v string, maxBytes int, truncate bool) []string {
	v = strings.TrimSpace(v)
	if len(v) > maxBytes {
		if !truncate {
			return set
		}
		v = strings.TrimSpace(truncateUTF8(v, maxBytes))
	}
	if v == "" || len(set) >= maxValues {
		return set
	}
	used := 0
	for _, s := range set {
		if strings.EqualFold(s, v) {
			return set
		}
		used += len(s)
	}
	if used+len(v) > maxSetBytes {
		return set
	}
	return append(set, strings.Clone(v))
}

// add appends v to a capped set unless an equal value (case-insensitive) is
// present. Long values are truncated on a UTF-8 boundary and the set stays
// within maxSetBytes. v may be borrowed; the set keeps a copy.
func add(set []string, v string) []string {
	return addBounded(set, v, maxValueBytes, true)
}

func addFactEntry(set []string, entry string) []string {
	prefix, value, ok := strings.Cut(entry, ": ")
	if !ok || strings.TrimSpace(value) == "" || len(value) > maxValueBytes {
		return set
	}
	return addBounded(set, entry, len(prefix)+2+maxValueBytes, false)
}

func addAllFacts(set, vs []string) []string {
	for _, v := range vs {
		set = addFactEntry(set, v)
	}
	return set
}

func addVLAN(set []uint16, v uint16) []uint16 {
	if v == 0 || len(set) >= maxValues {
		return set
	}
	for _, s := range set {
		if s == v {
			return set
		}
	}
	return append(set, v)
}

// Drain returns everything observed since the previous drain, merged across
// cores, and starts empty shards.
func (c *Collector) Drain() ([]*Host, []*Service) {
	hosts := map[netip.Addr]*Host{}
	svcs := map[serviceKey]*Service{}
	for _, s := range c.shards {
		s.mu.Lock()
		hs, ss := s.hosts, s.svcs
		s.hosts, s.svcs = map[netip.Addr]*Host{}, map[serviceKey]*Service{}
		s.mu.Unlock()
		for k, h := range hs {
			if m := hosts[k]; m != nil {
				m.merge(h)
			} else {
				hosts[k] = h
			}
		}
		for k, v := range ss {
			if m := svcs[k]; m != nil {
				m.merge(v)
			} else {
				svcs[k] = v
			}
		}
	}
	c.dhcpMu.Lock()
	for k, v := range c.dhcp {
		if time.Since(v.seen) > dhcpTTL {
			delete(c.dhcp, k)
		}
	}
	c.dhcpMu.Unlock()
	c.s7Mu.Lock()
	for k, v := range c.s7 {
		if time.Since(v.seen) > s7TTL {
			delete(c.s7, k)
		}
	}
	c.s7Count.Store(uint64(len(c.s7)))
	c.s7Mu.Unlock()
	outH := make([]*Host, 0, len(hosts))
	for _, h := range hosts {
		outH = append(outH, h)
	}
	outS := make([]*Service, 0, len(svcs))
	for _, v := range svcs {
		outS = append(outS, v)
	}
	return outH, outS
}

func (h *Host) merge(o *Host) {
	h.FirstSeen, h.LastSeen = span(h.FirstSeen, h.LastSeen, o.FirstSeen.UnixNano(), o.LastSeen.UnixNano())
	h.MACs = addAll(h.MACs, o.MACs)
	h.Hostnames = addAll(h.Hostnames, o.Hostnames)
	h.OSHints = addAll(h.OSHints, o.OSHints)
	h.ICS = addAll(h.ICS, o.ICS)
	h.Identity = addAllFacts(h.Identity, o.Identity)
	for _, v := range o.VLANs {
		h.VLANs = addVLAN(h.VLANs, v)
	}
	h.Flows += o.Flows
	h.PacketsOut += o.PacketsOut
	h.PacketsIn += o.PacketsIn
	h.BytesOut += o.BytesOut
	h.BytesIn += o.BytesIn
}

func (v *Service) merge(o *Service) {
	v.FirstSeen, v.LastSeen = span(v.FirstSeen, v.LastSeen, o.FirstSeen.UnixNano(), o.LastSeen.UnixNano())
	v.Protocols = addAll(v.Protocols, o.Protocols)
	v.Software = addAll(v.Software, o.Software)
	v.Flows += o.Flows
}

func addAll(set, vs []string) []string {
	for _, v := range vs {
		set = add(set, v)
	}
	return set
}
