package asset

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxSubDevices bounds the sub-devices served per asset.
const maxSubDevices = 1000

// SubDevice is a device reached through an asset acting as a router: a
// BACnet device on an MS/TP (or other) network behind a BACnet/IP router.
// One IP answers for all of them; the network number and the MAC on that
// network (NPDU SNET/SADR) tell them apart. The router stays an asset of
// its own and the sub-device carries the identity facts it reported. A
// device whose messages a BBMD forwards is kept the same way behind the BBMD.
type SubDevice struct {
	IP        netip.Addr `ch:"ip"`      // the router
	Network   uint16     `ch:"network"` // 0 for a BACnet/IP device behind a BBMD
	MAC       string     `ch:"mac"`     // as shark formats it, e.g. "1d" for MS/TP; address:port on BACnet/IP
	FirstSeen time.Time  `ch:"first_seen" json:"first_seen"`
	LastSeen  time.Time  `ch:"last_seen" json:"last_seen"`
	Identity  []string   `ch:"identity"`
}

type subKey struct {
	ip      netip.Addr
	network uint16
	mac     string
}

// subDevice returns the shard's entry for the device at network/mac behind
// the router ip, nil when ip is not tracked or the shard is full. Runs
// under s.mu.
func (c *Collector) subDevice(s *shard, ip netip.Addr, network uint16, mac string, ts int64) *SubDevice {
	ip = ip.Unmap()
	if !c.tracked(ip) {
		return nil
	}
	k := subKey{ip, network, mac}
	d := s.subs[k]
	if d == nil {
		if len(s.subs) >= c.cfg.MaxHosts {
			c.dropped.Add(1)
			return nil
		}
		d = &SubDevice{IP: ip, Network: network, MAC: strings.Clone(mac)}
		k.mac = d.MAC
		s.subs[k] = d
	}
	d.FirstSeen, d.LastSeen = span(d.FirstSeen, d.LastSeen, ts, ts)
	return d
}

// DrainSubDevices returns the sub-devices observed since the previous
// call, merged across cores.
func (c *Collector) DrainSubDevices() []*SubDevice {
	out := map[subKey]*SubDevice{}
	for _, s := range c.shards {
		s.mu.Lock()
		ds := s.subs
		s.subs = map[subKey]*SubDevice{}
		s.mu.Unlock()
		for k, d := range ds {
			m := out[k]
			if m == nil {
				out[k] = d
				continue
			}
			m.FirstSeen, m.LastSeen = span(m.FirstSeen, m.LastSeen, d.FirstSeen.UnixNano(), d.LastSeen.UnixNano())
			m.Identity = addAll(m.Identity, d.Identity)
		}
	}
	list := make([]*SubDevice, 0, len(out))
	for _, d := range out {
		list = append(list, d)
	}
	return list
}

func subDevicesDDL(db, set, ttl string) string {
	return `CREATE TABLE IF NOT EXISTS ` + db + `.asset_subdevices (
  ip IPv6,
  network UInt16,
  mac String,
  first_seen SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
  last_seen SimpleAggregateFunction(max, DateTime64(3, 'UTC')),
  identity ` + set + `
) ENGINE = AggregatingMergeTree
ORDER BY (ip, network, mac)` + ttl
}

func (s *Store) insertSubDevices(ctx context.Context, subs []*SubDevice) error {
	if len(subs) == 0 {
		return nil
	}
	b, err := s.conn.PrepareBatch(ctx, "INSERT INTO "+s.db+".asset_subdevices")
	if err != nil {
		return err
	}
	for _, d := range subs {
		if err := b.AppendStruct(d); err != nil {
			b.Abort()
			return err
		}
	}
	return b.Send()
}

// SubDeviceRow is a sub-device as queried, with its probe database on
// the manager.
type SubDeviceRow struct {
	SubDevice
	Database string `json:"_database"`
	Total    uint64 `ch:"total" json:"total"` // devices behind the same host
}

// SubDevices returns the devices behind exactly the hosts on this page, at
// most maxSubDevices per host.
func (s *Store) SubDevices(ctx context.Context, hosts []HostRow) ([]SubDeviceRow, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	in, params := s.hostsIn(hosts)
	var out []SubDeviceRow
	source := s.sourceColumn()
	q := "SELECT *" + source + ", count() OVER (PARTITION BY ip" + source + ") AS total FROM " + s.db + ".asset_subdevices FINAL WHERE " + in +
		" ORDER BY ip, network, mac LIMIT " + strconv.Itoa(maxSubDevices) + " BY ip" + source
	if err := s.selectRows(ctx, q, params, &out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].IP = out[i].IP.Unmap()
	}
	return out, nil
}

// SubDeviceJSON is a device behind a router as the API serves it.
type SubDeviceJSON struct {
	Network     uint16            `json:"network"`
	MAC         string            `json:"mac"`
	FirstSeenNs int64             `json:"first_seen_ns"`
	LastSeenNs  int64             `json:"last_seen_ns"`
	Device      map[string]string `json:"device"`
	Claims      []Claim           `json:"claims"`
}

func subDeviceJSON(d SubDevice) SubDeviceJSON {
	slices.Sort(d.Identity)
	claims := Claims(d.Identity)
	_, device := summarize(claims)
	return SubDeviceJSON{Network: d.Network, MAC: d.MAC, FirstSeenNs: d.FirstSeen.UnixNano(), LastSeenNs: d.LastSeen.UnixNano(),
		Device: device, Claims: nonNil(claims)}
}
