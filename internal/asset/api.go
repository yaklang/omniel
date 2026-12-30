package asset

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// AssetJSON is an asset as the API serves it.
type AssetJSON struct {
	Probe       string        `json:"probe,omitempty"`
	IP          string        `json:"ip"`
	Hostnames   []string      `json:"hostnames"`
	MACs        []string      `json:"macs"`
	OS          string        `json:"os"`
	OSHints     []string      `json:"os_hints"`
	ICS         []string      `json:"ics"`
	VLANs       []uint16      `json:"vlans"`
	FirstSeenNs int64         `json:"first_seen_ns"`
	LastSeenNs  int64         `json:"last_seen_ns"`
	Flows       uint64        `json:"flows"`
	PacketsOut  uint64        `json:"packets_out"`
	PacketsIn   uint64        `json:"packets_in"`
	BytesOut    uint64        `json:"bytes_out"`
	BytesIn     uint64        `json:"bytes_in"`
	Services    []ServiceJSON `json:"services"`
	OSSource    string        `json:"os_source"` // the hint or identity fact OS rests on
	Domains     []string      `json:"domains"`
	// Device holds the first claim of each device attribute: vendor,
	// model, firmware, serial, device_name, device_type, ...
	Device map[string]string `json:"device"`
	Claims []Claim           `json:"claims"` // what identity facts say, with their sources
	// SubDevices are the devices behind this asset when it routes for
	// them (BACnet routers), by network and MAC: the first maxSubDevices of
	// SubDevicesTotal.
	SubDevices      []SubDeviceJSON `json:"subdevices"`
	SubDevicesTotal uint64          `json:"subdevices_total"`
}

type ServiceJSON struct {
	Transport   string   `json:"transport"`
	Port        uint16   `json:"port"`
	Protocols   []string `json:"protocols"`
	Software    []string `json:"software"`
	FirstSeenNs int64    `json:"first_seen_ns"`
	LastSeenNs  int64    `json:"last_seen_ns"`
	Flows       uint64   `json:"flows"`
}

type pageJSON struct {
	Items    []AssetJSON `json:"items"`
	Total    int         `json:"total"`
	Page     int         `json:"page"`
	PageSize int         `json:"page_size"`
}

// Handler serves
//
//	GET /api/v1/assets?probe=&net=&service=&ics=1&q=&page=&page_size=
//	GET /api/v1/assets/detail?probe=&ip=
func Handler(s *Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/assets", s.handleList)
	mux.HandleFunc("GET /api/v1/assets/detail", s.handleDetail)
	return mux
}

func (s *Store) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := positive(q.Get("page"), 1)
	size := min(positive(q.Get("page_size"), 25), 200)
	ics, _ := strconv.ParseBool(q.Get("ics"))
	hosts, total, err := s.List(r.Context(), Filter{
		Probe:   strings.TrimSpace(q.Get("probe")),
		Network: strings.TrimSpace(q.Get("net")),
		Service: strings.ToLower(strings.TrimSpace(q.Get("service"))),
		ICS:     ics,
		Query:   strings.TrimSpace(q.Get("q")),
		Limit:   size,
		Offset:  min(page-1, math.MaxInt/size) * size, // no overflow
	})
	if err != nil {
		writeError(w, err)
		return
	}
	items, err := s.withServices(r, hosts)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pageJSON{Items: items, Total: total, Page: page, PageSize: size})
}

func (s *Store) handleDetail(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ip, err := netip.ParseAddr(q.Get("ip"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ip: " + err.Error()})
		return
	}
	hosts, _, err := s.List(r.Context(), Filter{
		Probe: strings.TrimSpace(q.Get("probe")), Network: ip.Unmap().String(), Limit: 1,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	if len(hosts) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
		return
	}
	items, err := s.withServices(r, hosts)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items[0])
}

func (s *Store) withServices(r *http.Request, hosts []HostRow) ([]AssetJSON, error) {
	svcs, err := s.Services(r.Context(), hosts)
	if err != nil {
		return nil, err
	}
	type hostKey struct {
		db string
		ip netip.Addr
	}
	byHost := map[hostKey][]ServiceJSON{}
	subs, err := s.SubDevices(r.Context(), hosts)
	if err != nil {
		return nil, err
	}
	subsByHost := map[hostKey][]SubDeviceJSON{}
	subTotals := map[hostKey]uint64{}
	for _, d := range subs {
		key := hostKey{d.Database, d.IP}
		subsByHost[key] = append(subsByHost[key], subDeviceJSON(d.SubDevice))
		subTotals[key] = d.Total
	}
	for _, v := range svcs {
		key := hostKey{v.Database, v.IP}
		byHost[key] = append(byHost[key], ServiceJSON{
			Transport: v.Transport, Port: v.Port,
			Protocols:   nonNil(v.Protocols),
			Software:    nonNil(dedupAll(v.Software)),
			FirstSeenNs: v.FirstSeen.UnixNano(), LastSeenNs: v.LastSeen.UnixNano(), Flows: v.Flows,
		})
	}
	out := make([]AssetJSON, len(hosts))
	for i, h := range hosts {
		hints := dedupAll(h.OSHints)
		slices.Sort(hints)
		slices.Sort(h.Identity)
		claims := Claims(h.Identity)
		os, osSource := GuessOS(hints, claims)
		domains, device := summarize(claims)
		out[i] = AssetJSON{
			Probe: strings.TrimPrefix(h.Database, s.probePrefix),
			IP:    h.IP.String(), Hostnames: nonNil(dedupAll(h.Hostnames)), MACs: nonNil(h.MACs),
			OS: os, OSHints: nonNil(hints), OSSource: osSource, Domains: nonNil(domains), Device: device, Claims: nonNil(claims),
			ICS: nonNil(h.ICS), VLANs: nonNil(h.VLANs),
			FirstSeenNs: h.FirstSeen.UnixNano(), LastSeenNs: h.LastSeen.UnixNano(), Flows: h.Flows,
			PacketsOut: h.PacketsOut, PacketsIn: h.PacketsIn, BytesOut: h.BytesOut, BytesIn: h.BytesIn,
			Services:        nonNil(byHost[hostKey{h.Database, h.IP}]),
			SubDevices:      nonNil(subsByHost[hostKey{h.Database, h.IP}]),
			SubDevicesTotal: subTotals[hostKey{h.Database, h.IP}],
		}
		slices.Sort(out[i].ICS)
	}
	return out, nil
}

// summarize collects the domains of claims and the first claim of each
// device attribute.
func summarize(claims []Claim) (domains []string, device map[string]string) {
	device = map[string]string{}
	for _, c := range claims {
		switch c.Attribute {
		case "domain":
			domains = dedup(domains, c.Value)
		case "os", "hostname", "dhcp_fingerprint":
		default:
			if device[c.Attribute] == "" {
				device[c.Attribute] = c.Value
			}
		}
	}
	return domains, device
}

func dedup(set []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return set
	}
	for _, s := range set {
		if strings.EqualFold(s, v) {
			return set
		}
	}
	return append(set, v)
}

func dedupAll(vs []string) []string {
	var set []string
	for _, v := range vs {
		set = dedup(set, v)
	}
	return set
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func positive(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return def
}

func writeError(w http.ResponseWriter, err error) {
	code := http.StatusBadGateway
	if errors.Is(err, ErrFilter) {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
