package platform

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yaklang/omniel/internal/api"
)

type query struct {
	Version                                              int
	View, Address, Peer, Protocol, CommunityID, From, To string
	Limit                                                int
	Via                                                  []string
	start, end                                           int64
}

var timestampPattern = regexp.MustCompile(`^\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(\.\d{1,9})?([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)$`)
var protocolName = regexp.MustCompile("^[a-z0-9_-]{1,32}$")
var errQuery = errors.New("invalid query")
var errStore = errors.New("无法查询本地存储")

func parseQuery(body []byte) (query, error) {
	q := query{Limit: 50}
	// An unknown, duplicated or null filter must never widen a query.
	keys := object{"version": &q.Version, "view": &q.View, "address": &q.Address, "peer": &q.Peer, "protocol": &q.Protocol, "communityId": &q.CommunityID, "from": &q.From, "to": &q.To, "limit": &q.Limit, "via": &q.Via}
	d := json.NewDecoder(bytes.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') || !utf8.Valid(body) {
		return q, errQuery
	}
	for d.More() {
		k, e := d.Token()
		key, _ := k.(string)
		var v json.RawMessage
		if e != nil || keys[key] == nil || d.Decode(&v) != nil || string(v) == "null" || json.Unmarshal(v, keys[key]) != nil {
			return q, errQuery
		}
		delete(keys, key)
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return q, errQuery
	}
	if q.View == "activity" {
		for _, k := range []string{"peer", "protocol", "communityId", "limit"} {
			if keys[k] == nil {
				return q, errQuery
			}
		}
	} else if keys["via"] == nil {
		return q, errQuery
	}
	if q.Version != 1 || q.View != "sessions" && q.View != "records" && q.View != "activity" || len(q.Via) > 8 || q.Limit < 1 || q.Limit > 50 ||
		keys["protocol"] == nil && !protocolName.MatchString(q.Protocol) || utf8.RuneCountInString(q.CommunityID) > 64 || controls.MatchString(q.CommunityID) {
		return q, errQuery
	}
	addresses := []*string{&q.Address, &q.Peer}
	for i := range q.Via {
		addresses = append(addresses, &q.Via[i])
	}
	for _, v := range addresses {
		if v == &q.Peer && keys["peer"] != nil {
			continue
		}
		a := ip(*v)
		if !a.IsValid() || a.Zone() != "" {
			return q, errQuery
		}
		*v = a.String()
	}
	if !timestampPattern.MatchString(q.From) || !timestampPattern.MatchString(q.To) {
		return q, errQuery
	}
	from, e := time.Parse(time.RFC3339Nano, strings.ToUpper(q.From))
	to, e2 := time.Parse(time.RFC3339Nano, strings.ToUpper(q.To))
	q.start, q.end = from.UnixNano(), to.UnixNano()
	if e != nil || e2 != nil || q.start < 0 || q.end < q.start || q.end-q.start > int64(time.Hour) || !time.Unix(0, q.start).Equal(from) || !time.Unix(0, q.end).Equal(to) {
		return q, errQuery
	}
	return q, nil
}
func (q query) matches(a, b netip.Addr, proto, cid string) bool {
	if !a.IsValid() || !b.IsValid() || a.IsUnspecified() || b.IsUnspecified() || proto == "" || q.Protocol != "" && proto != q.Protocol || q.CommunityID != "" && q.CommunityID != cid {
		return false
	}
	return a.String() == q.Address && (q.Peer == "" || b.String() == q.Peer) || b.String() == q.Address && (q.Peer == "" || a.String() == q.Peer)
}

func stamp(ns int64) string { return time.Unix(0, ns).UTC().Format(time.RFC3339Nano) }
func (q query) session(f api.Flow) object {
	a, b := ip(f.SrcIP), ip(f.DstIP)
	t, p := strings.ToLower(f.Transport), strings.ToLower(f.ApplicationProtocol)
	if p == "" {
		p = t
	}
	if t == "" || !q.matches(a, b, p, f.CommunityID) || f.FirstSeenNs < 0 || f.LastSeenNs < f.FirstSeenNs || f.LastSeenNs < q.start || f.FirstSeenNs > q.end {
		return nil
	}
	id := "s:" + digest(",", f.Probe, f.VLAN, f.FirstSeenNs, t, a.String(), f.SrcPort, b.String(), f.DstPort, f.CommunityID)
	o := object{"id": id, "transport": t, "protocol": p, "source": endpoint(a, f.SrcPort, t), "destination": endpoint(b, f.DstPort, t),
		"start": stamp(f.FirstSeenNs), "end": stamp(f.LastSeenNs), "bytesToDestination": f.BytesC2S, "bytesToSource": f.BytesS2C,
		"packetsToDestination": f.PacketsC2S, "packetsToSource": f.PacketsS2C}
	put(o, "communityId", f.CommunityID)
	put(o, "closeReason", f.CloseReason)
	return o
}
func (q query) record(l api.ProtocolLog) object {
	a, b := ip(l.SrcIP), ip(l.DstIP)
	t, p := strings.ToLower(l.Transport), strings.ToLower(l.Protocol)
	if !q.matches(a, b, p, l.CommunityID) || l.TimestampNs < q.start || l.TimestampNs > q.end {
		return nil
	}
	id := l.ID
	if id == "" || utf8.RuneCountInString(id) > 128 {
		id = "r:" + digest(",", p, l.TimestampNs, l.CommunityID, a.String(), l.SrcPort, b.String(), l.DstPort)
	}
	o := object{"id": id, "protocol": p, "source": endpoint(a, l.SrcPort, t), "destination": endpoint(b, l.DstPort, t), "time": stamp(l.TimestampNs)}
	put(o, "transport", t)
	put(o, "communityId", l.CommunityID)
	if f := fields(p, l.Fields); len(f) > 0 {
		o["fields"] = f
	}
	return o
}

func (q query) sessions(ctx context.Context, store api.Store) ([]object, bool, error) {
	f := api.FlowFilter{StartNs: q.start, EndNs: q.end, Protocol: q.Protocol, CommunityID: q.CommunityID, Page: 1, PageSize: q.Limit + 1, SortBy: "last_seen", SortOrder: "desc"}
	if q.Peer == "" {
		f.IP = q.Address
	} else {
		f.SrcIP = q.Address
		f.DstIP = q.Peer
	}
	filters := []api.FlowFilter{f}
	if q.Peer != "" && q.Peer != q.Address {
		f.SrcIP, f.DstIP = f.DstIP, f.SrcIP
		filters = append(filters, f)
	}
	type row struct {
		first, last int64
		item        object
	}
	var rows []row
	probes := map[string]bool{}
	more := false
	for _, f := range filters {
		page, err := store.QueryFlows(ctx, f)
		if err != nil {
			return nil, false, errStore
		}
		more = more || len(page.Items) > q.Limit
		for _, v := range page.Items {
			probes[v.Probe] = true
			if len(probes) > 1 {
				return nil, false, errStore
			}
			if item := q.session(v); item != nil {
				rows = append(rows, row{v.FirstSeenNs, v.LastSeenNs, item})
			}
		}
	}
	if len(filters) > 1 {
		sort.Slice(rows, func(i, j int) bool {
			a, b := rows[i], rows[j]
			if a.last != b.last {
				return a.last > b.last
			}
			if a.first != b.first {
				return a.first > b.first
			}
			return str(a.item["id"]) < str(b.item["id"])
		})
	}
	out := make([]object, 0, q.Limit)
	for _, r := range rows {
		if len(out) == q.Limit {
			return out, true, nil
		}
		out = append(out, r.item)
	}
	return out, more, nil
}

func (q query) records(ctx context.Context, store api.Store) ([]object, bool, error) {
	size := q.Limit + 1
	if q.Peer != "" {
		size = 200
	}
	seen, probes := map[string]bool{}, map[string]bool{}
	out := make([]object, 0, q.Limit)
	for page := 1; page <= 5; page++ {
		if deadline, ok := ctx.Deadline(); ok && page > 1 && time.Until(deadline) < 500*time.Millisecond {
			return out, true, nil
		}
		res, err := store.QueryProtocols(ctx, api.ProtocolFilter{StartNs: q.start, EndNs: q.end, IP: q.Address, Protocol: q.Protocol, CommunityID: q.CommunityID, Page: page, PageSize: size})
		if err != nil {
			return nil, false, errStore
		}
		for _, l := range res.Items {
			probes[l.Probe] = true
			if len(probes) > 1 {
				return nil, false, errStore
			}
		}
		for _, l := range res.Items {
			item := q.record(l)
			if item == nil {
				continue
			}
			id := str(item["id"])
			if q.Peer != "" && seen[id] {
				continue
			}
			seen[id] = true
			if len(out) == q.Limit {
				return out, true, nil
			}
			out = append(out, item)
		}
		if q.Peer == "" {
			return out, len(res.Items) > q.Limit, nil
		}
		if len(res.Items) < size || page*size >= res.Total {
			return out, false, nil
		}
	}
	return out, true, nil
}

// activity counts the HTTP requests of an address: what it sent itself and
// what the proxies in via forwarded for it. Nothing about single requests.
func (q query) activity(ctx context.Context, store api.Store) ([]byte, error) {
	t, err := store.QueryRequests(ctx, api.RequestFilter{StartNs: q.start, EndNs: q.end, Client: q.Address, Proxies: q.Via})
	if err != nil {
		return nil, errStore
	}
	out := object{}
	for k, c := range map[string]api.RequestCount{"direct": t.Direct, "forwarded": t.Forwarded} {
		if c.Requests > 0 {
			out[k] = object{"requests": c.Requests, "paths": c.Paths, "sites": c.Sites, "status2xx": c.Status2, "status3xx": c.Status3,
				"status4xx": c.Status4, "status5xx": c.Status5, "first": stamp(c.FirstNs), "last": stamp(c.LastNs)}
		}
	}
	return json.Marshal(object{"version": 1, "truncated": false, "activity": out})
}

func answer(view string, rows []object, more bool) []byte {
	// Encode each row once. Re-encoding a large response for each discarded
	// record can cost more than the entire lookup deadline.
	items := make([]json.RawMessage, 0, len(rows))
	size := len(`{"version":1,"truncated":false,"":[]}`) + len(view)
	for _, row := range rows {
		b, _ := json.Marshal(row)
		if len(items) > 0 {
			size++
		}
		size += len(b)
		if size > 1<<20 {
			more = true
			break
		}
		items = append(items, b)
	}
	data, _ := json.Marshal(object{"version": 1, view: items, "truncated": more})
	return data
}

func (s *Service) traffic(w http.ResponseWriter, r *http.Request) {
	token := s.lookup.Load()
	if token == nil || r.TLS == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, code string) {
		write(w, status, object{"error": object{"code": code, "message": http.StatusText(status)}})
	}
	if r.Method != "POST" {
		fail(405, "invalid_argument")
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+*token)) != 1 {
		fail(401, "unauthorized")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		fail(429, "busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 7850*time.Millisecond)
	defer cancel()
	ctl := http.NewResponseController(w)
	deadline, _ := ctx.Deadline()
	_ = ctl.SetReadDeadline(deadline)
	defer ctl.SetReadDeadline(time.Time{})
	if r.ContentLength < 0 || r.ContentLength > 65536 || r.URL.RawQuery != "" {
		fail(400, "invalid_argument")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		fail(400, "invalid_argument")
		return
	}
	q, err := parseQuery(body)
	if err != nil {
		fail(400, "invalid_argument")
		return
	}
	var data []byte
	var rows []object
	var more bool
	switch q.View {
	case "activity":
		data, err = q.activity(ctx, s.store)
	case "records":
		rows, more, err = q.records(ctx, s.store)
	default:
		rows, more, err = q.sessions(ctx, s.store)
	}
	if ctx.Err() != nil {
		fail(504, "timeout")
		return
	}
	if err != nil || token != s.lookup.Load() {
		fail(503, "unavailable")
		return
	}
	if data == nil {
		data = answer(q.View, rows, more)
	}
	if ctx.Err() != nil {
		fail(504, "timeout")
		return
	}
	s.mu.Lock()
	s.status.Queries.add(time.Now().UTC(), 1)
	s.mu.Unlock()
	_, _ = w.Write(data)
}
