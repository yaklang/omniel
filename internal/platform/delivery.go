package platform

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/omniel/internal/api"
)

const (
	overlap        = int64(15 * time.Minute)
	repeat         = int64(24 * time.Hour)
	oldest         = 7 * repeat
	checkpointKeys = 5000
	maxKeys        = 100000
)

type activity struct {
	Last    time.Time     `json:"last"`
	Count   int           `json:"count"`
	Minutes map[int64]int `json:"-"`
}

func (a *activity) add(now time.Time, n int) {
	if a.Minutes == nil {
		a.Minutes = map[int64]int{}
	}
	a.Last = now
	a.Minutes[now.Unix()/60] += n
}
func (a activity) view(now time.Time) activity {
	for k, n := range a.Minutes {
		if k <= now.Unix()/60-1440 {
			delete(a.Minutes, k)
		} else {
			a.Count += n
		}
	}
	a.Minutes = nil
	return a
}

type disposition struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Alerted  bool   `json:"alerted"`
	Incident *struct {
		Verdict string `json:"verdict"`
		URL     string `json:"url"`
	} `json:"incident"`
	Block struct {
		State string `json:"state"`
		Point struct {
			Label string `json:"label"`
		} `json:"point"`
		ExpiresAt string `json:"expiresAt"`
		Reason    string `json:"reason"`
		Verify    string `json:"verify"`
		URL       string `json:"url"`
	} `json:"block"`
}
type recent struct {
	Time     time.Time   `json:"time"`
	Source   string      `json:"source"`
	Via      string      `json:"via,omitempty"` // The proxy that named Source as its client.
	Title    string      `json:"title"`
	Severity string      `json:"severity"`
	Raised   bool        `json:"raised"`
	Result   disposition `json:"result"`
}
type queued struct {
	UID, Conversation string
	Row               recent
	Event             []byte
}
type cursor struct {
	Owner                   string
	Through                 int64 // Last completed window end, inclusive.
	Floor                   int64 // Never replay timestamps evicted under memory pressure.
	Next                    int64 // First unfinished range, including an interrupted replay.
	Page                    int   // Only used for a burst at a single nanosecond.
	Generation              string
	newSeen, newSent        map[string]int64
	Seen, Sent              map[string]int64
	Pending                 []queued
	Rows                    []recent
	Delivered               map[int64]int
	Last, Checked, Verified time.Time
	Verification            string

	// Earliest timestamp to revisit when each reader advances.
	ProbeReplay map[string]int64 `json:",omitempty"`
}

func (s *Service) stateFile() string { return filepath.Join(s.dir, "link-state.json") }
func (s *Service) batchFile() string { return filepath.Join(s.dir, "link-inflight.json") }

func (s *Service) readCursor(c config) (cursor, error) {
	var cur cursor
	owner := c.owner()
	b, err := os.ReadFile(s.stateFile())
	if err == nil {
		if json.Unmarshal(b, &cur) != nil || cur.Owner == "" {
			return s.restartCursor(owner, s.stateFile())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return cursor{}, errState
	}
	if cur.Owner != owner {
		cur = cursor{Owner: owner}
	}
	if cur.Seen == nil {
		cur.Seen = map[string]int64{}
	}
	if cur.Sent == nil {
		cur.Sent = map[string]int64{}
	}
	if cur.Delivered == nil {
		cur.Delivered = map[int64]int{}
	}
	cur.newSeen, cur.newSent = map[string]int64{}, map[string]int64{}
	if cur.Generation != "" {
		b, err = os.ReadFile(s.batchFile())
		if err == nil {
			var batch cursor
			if json.Unmarshal(b, &batch) != nil || batch.Generation == "" || batch.Delivered == nil || batch.Seen == nil || batch.Sent == nil {
				return s.restartCursor(owner, s.batchFile())
			}
			if batch.Owner == owner && batch.Generation == cur.Generation {
				maps.Copy(cur.Seen, batch.Seen)
				maps.Copy(cur.Sent, batch.Sent)
				batch.newSeen, batch.newSent = batch.Seen, batch.Sent
				batch.Seen, batch.Sent = cur.Seen, cur.Sent
				cur = batch
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return cursor{}, errState
		}
	}
	cur.expire(time.Now())
	return cur, nil
}

func (s *Service) restartCursor(owner, path string) (cursor, error) {
	if os.Rename(path, path+".corrupt-"+uuid.NewString()) != nil {
		return cursor{}, errState
	}
	now := time.Now().UnixNano()
	cur := cursor{Owner: owner, Floor: now, Through: now, Seen: map[string]int64{}, Sent: map[string]int64{}, Delivered: map[int64]int{}}
	if err := s.saveCursor(&cur); err != nil {
		return cursor{}, err
	}
	s.mu.Lock()
	s.recovered = true
	s.mu.Unlock()
	return cur, nil
}

func (c *cursor) mark(uid, conversation string, ts int64) {
	c.Seen[uid], c.newSeen[uid] = ts, ts
	if conversation != "" {
		c.Sent[conversation], c.newSent[conversation] = ts, ts
	}
}

// Keep the exact outstanding payload durable without rewriting both full
// maps twice per request. Each delta is cumulative since the last snapshot.
func (s *Service) saveBatch() error {
	c := s.cur
	if c.Generation == "" || len(c.newSeen) >= checkpointKeys {
		return s.checkpoint()
	}
	c.Seen, c.Sent = c.newSeen, c.newSent
	b, err := json.Marshal(c)
	if err != nil || save(s.batchFile(), b) != nil {
		return errState
	}
	return nil
}

func (s *Service) checkpoint() error { return s.saveCursor(&s.cur) }
func (s *Service) saveCursor(c *cursor) error {
	c.expire(time.Now())
	// Never evict a timestamp while one of its pages is still in flight.
	complete := c.Through
	cut := c.Through - overlap
	if c.Next > 0 {
		complete = min(complete, c.Next-1)
		// An unfinished replay still needs the preceding day of conversation keys.
		cut = min(cut, c.Next)
	}
	for _, from := range c.ProbeReplay {
		cut = min(cut, from)
	}
	c.Floor = max(c.Floor, prune(c.Seen, cut, complete), prune(c.Sent, cut-repeat, complete))
	snapshot := *c
	snapshot.Generation = uuid.NewString()
	b, err := json.Marshal(snapshot)
	if err != nil || save(s.stateFile(), b) != nil {
		return errState
	}
	// A crash before removal leaves a delta with a different generation.
	c.Generation = snapshot.Generation
	c.newSeen, c.newSent = map[string]int64{}, map[string]int64{}
	_ = os.Remove(s.batchFile())
	return nil
}

func (c *cursor) expire(now time.Time) {
	for len(c.Rows) > 0 && now.Sub(c.Rows[len(c.Rows)-1].Time) > 24*time.Hour {
		c.Rows = c.Rows[:len(c.Rows)-1]
	}
	if now.Sub(c.Verified) > 24*time.Hour {
		c.Verification = ""
		c.Verified = time.Time{}
	}
	for k := range c.Delivered {
		if k <= now.Unix()/60-1440 {
			delete(c.Delivered, k)
		}
	}
}

func prune(m map[string]int64, cut, complete int64) int64 {
	for k, t := range m {
		if t < cut && t <= complete {
			delete(m, k)
		}
	}
	if len(m) <= maxKeys {
		return 0
	}
	times := make([]int64, 0, len(m))
	for _, t := range m {
		times = append(times, t)
	}
	slices.Sort(times)
	boundary := min(complete, times[len(times)-maxKeys-1])
	var floor int64
	for k, t := range m {
		if t <= boundary {
			delete(m, k)
			floor = max(floor, t)
		}
	}
	return floor
}

func (s *Service) deliver(ctx context.Context, r *round) error {
	c := &s.cur
	for len(c.Pending) > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		size := min(500, len(c.Pending))
		for {
			var body []byte
			for i, v := range c.Pending[:size] {
				if len(body)+len(v.Event)+1 > 1<<20 {
					size = i
					break
				}
				body = append(body, v.Event...)
				body = append(body, '\n')
			}
			if size == 0 {
				return errState
			}
			code, response, err := s.request(ctx, s.cfg.PlatformURL, "events", s.cfg.grant("alerts"), body)
			if err != nil {
				return err
			}
			var ack struct {
				Events []struct {
					Line int
					ID   string
				}
				Error struct{ Lines []struct{ Line int } }
			}
			if code != 413 && json.Unmarshal(response, &ack) != nil {
				return errResponse
			}
			if code == 413 && size > 1 {
				size /= 2
				continue
			}
			if code != 202 {
				invalid := map[int]bool{}
				if code == 413 {
					invalid[1] = true
				}
				for _, v := range ack.Error.Lines {
					if v.Line >= 1 && v.Line <= size {
						invalid[v.Line] = true
					}
				}
				if len(invalid) == 0 {
					return errResponse
				}
				kept := c.Pending[:0]
				for i, v := range c.Pending {
					if invalid[i+1] {
						c.mark(v.UID, "", v.Row.Time.UnixNano())
					} else {
						kept = append(kept, v)
					}
				}
				c.Pending = kept
				r.warning = "已跳过平台拒收的无效记录"
			} else {
				if len(ack.Events) != size {
					return errResponse
				}
				for i, e := range ack.Events {
					if e.Line != i+1 || uuid.Validate(e.ID) != nil {
						return errResponse
					}
				}
				for i, v := range c.Pending[:size] {
					ts := v.Row.Time.UnixNano()
					c.mark(v.UID, v.Conversation, ts)
					v.Row.Result.ID = ack.Events[i].ID
					c.Rows = append(c.Rows, v.Row)
				}
				sort.SliceStable(c.Rows, func(i, j int) bool { return c.Rows[i].Time.After(c.Rows[j].Time) })
				c.Rows = c.Rows[:min(200, len(c.Rows))]
				c.Last = time.Now().UTC()
				c.Delivered[c.Last.Unix()/60] += size
				c.Pending = c.Pending[size:]
			}
			if err := s.saveBatch(); err != nil {
				return err
			}
			break
		}
	}
	return nil
}

func (s *Service) window(ctx context.Context, r *round, start, end int64) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f := api.AlertFilter{StartNs: start, EndNs: end, Page: 1, PageSize: 200}
	if start == end && start == s.cur.Next {
		f.Page = max(1, s.cur.Page)
	}
	page, err := s.store.QueryAlerts(ctx, f)
	if err != nil {
		return errStore
	}
	// Offset pagination shifts under late inserts. Bisect first, and use
	// offsets only for bursts with exactly the same nanosecond timestamp.
	if page.Total > 200 && start < end {
		mid := start + (end-start)/2
		if err := s.window(ctx, r, start, mid); err != nil {
			return err
		}
		return s.window(ctx, r, mid+1, end)
	}
	for {
		if len(page.Items) == 0 && page.Total > (f.Page-1)*200 {
			return errStore
		}
		sort.SliceStable(page.Items, func(i, j int) bool { return page.Items[i].TimestampNs < page.Items[j].TimestampNs })
		if err := s.forward(ctx, r, page.Items); err != nil {
			return err
		}
		if f.Page*200 >= page.Total {
			break
		}
		f.Page++
		s.cur.Page = f.Page
		page, err = s.store.QueryAlerts(ctx, f)
		if err != nil {
			return errStore
		}
	}
	s.cur.Through = max(s.cur.Through, end)
	s.cur.Next, s.cur.Page = end+1, 0
	return nil
}

func (s *Service) forward(ctx context.Context, r *round, items []api.Alert) error {
	c := &s.cur
	sent := map[string]int64{}
	seen := map[string]bool{}
	for _, a := range items {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		uid := identity(a)
		if _, ok := c.Seen[uid]; ok || seen[uid] {
			continue
		}
		seen[uid] = true
		n, raised := level(a, s.cfg)
		if s.cfg.Rules[ruleID(a)] == "ignore" || !raised && s.cfg.AlertsOnly {
			c.mark(uid, "", a.TimestampNs)
			continue
		}
		v := queued{UID: uid, Row: recent{Time: time.Unix(0, a.TimestampNs).UTC(), Title: printable(a.Signature), Severity: a.Severity, Source: a.SrcIP, Raised: raised}}
		if client := forwarded(a); client.IsValid() {
			v.Row.Source, v.Row.Via = client.String(), a.SrcIP
		}
		if !raised {
			v.Conversation = conversation(a)
			last, ok := sent[v.Conversation]
			if !ok {
				last, ok = c.Sent[v.Conversation]
			}
			if delta := a.TimestampNs - last; ok && delta > -repeat && delta < repeat {
				c.mark(uid, "", a.TimestampNs)
				continue
			}
			sent[v.Conversation] = a.TimestampNs
		}
		v.Event, _ = json.Marshal(r.finding(ctx, a, uid, n, raised))
		if len(v.Event) > 64<<10 {
			c.mark(uid, "", a.TimestampNs)
			r.warning = "已跳过超长告警"
			continue
		}
		c.Pending = append(c.Pending, v)
	}
	if len(c.Pending) == 0 {
		if len(c.newSeen) >= checkpointKeys {
			return s.checkpoint()
		}
		return nil
	}
	// Freeze the exact payload before the first attempt. More protocol
	// evidence may appear between a lost acknowledgement and a restart.
	if err := s.saveBatch(); err != nil {
		return err
	}
	return s.deliver(ctx, r)
}

// Keep scanning recent alerts even when a probe is offline. Widen one scan
// when its reader advances, retaining the usual overlap and deduplication
// keys for the gap. Next carries any interrupted scan across restarts.
func (c *cursor) fleetStart(start, end int64, until map[string]time.Time) int64 {
	replay := make(map[string]int64, len(until))
	normal := start
	for name, t := range until {
		from, ok := c.ProbeReplay[name]
		if !ok {
			from = normal
		}
		if t.After(time.Unix(0, end)) {
			t = time.Unix(0, end)
		}
		if t.After(time.Unix(0, from+overlap)) {
			start = min(start, from)
			from = t.UnixNano() - overlap
		}
		replay[name] = max(from, end-oldest, c.Floor+1)
	}
	c.ProbeReplay = replay
	return start
}

func (s *Service) report(ctx context.Context, r *round, now time.Time) error {
	end := now.Add(-15 * time.Second).UnixNano()
	cutoff := now.UnixNano() - oldest
	c := &s.cur
	first := c.Through == 0
	if first {
		c.Next = end - overlap
		c.Through = c.Next - 1
	} else if c.Through > end {
		c.Through = end
		c.Next, c.Page = 0, 0
	}
	if c.Through < cutoff {
		r.warning = "已跳过超过七天的告警"
	}
	valid := c.Pending[:0]
	for _, v := range c.Pending {
		if v.Row.Time.UnixNano() >= cutoff {
			valid = append(valid, v)
		} else {
			r.warning = "已跳过超过七天的告警"
		}
	}
	c.Pending = valid
	if err := s.deliver(ctx, r); err != nil {
		return err
	}
	start := max(c.Through-overlap, c.Next)
	if s.AlertsUntil != nil {
		// Alerts stored later than overlap after their time would be missed.
		if until := s.AlertsUntil(); until.IsZero() {
			return nil
		} else {
			end = min(end, until.UnixNano())
		}
	}
	if s.ProbeAlertsUntil != nil {
		if !first && c.Next > 0 {
			// An interrupted replay can start before the normal overlap.
			start = c.Next
		} else {
			start = c.fleetStart(start, end, s.ProbeAlertsUntil())
		}
	}
	start = max(cutoff, c.Floor+1, start)
	if start > end {
		return nil
	}
	if start != c.Next {
		c.Page = 0
	}
	c.Next = start
	// Resume a partially consumed timestamp before widening the query.
	if c.Page > 1 {
		if err := s.window(ctx, r, start, start); err != nil {
			return err
		}
		start++
	}
	if start <= end {
		if err := s.window(ctx, r, start, end); err != nil {
			return err
		}
	}
	c.Next = 0
	return nil
}

// Only retain same-origin links without credentials or query parameters.
func detailLink(base, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != "https" || "https://"+u.Host != base || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "\\") {
		return ""
	}
	return raw
}

func (s *Service) dispositions(ctx context.Context, now time.Time) error {
	c := &s.cur
	if now.Sub(c.Checked) < time.Minute {
		return nil
	}
	rows := map[string]*recent{}
	var ids []string
	for i := range c.Rows {
		v := &c.Rows[i]
		state := v.Result.Block.State
		if now.Sub(v.Time) > 24*time.Hour || state == "ended" || state == "refused" {
			continue
		}
		rows[v.Result.ID] = v
		ids = append(ids, v.Result.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	c.Checked = now
	body, _ := json.Marshal(object{"ids": ids})
	_, data, err := s.request(ctx, s.cfg.PlatformURL, "events/dispositions", s.cfg.grant("alerts"), body)
	if err != nil {
		return err
	}
	var result struct{ Items []disposition }
	if json.Unmarshal(data, &result) != nil || result.Items == nil {
		return errResponse
	}
	for _, d := range result.Items {
		row := rows[d.ID]
		if row == nil {
			continue
		}
		if d.Block.Verify != "" && d.Block.Verify != "unknown" && d.Block.Verify != row.Result.Block.Verify {
			c.Verification = d.Block.Verify
			c.Verified = now
		}
		d.Block.URL = detailLink(s.cfg.PlatformURL, d.Block.URL)
		if d.Incident != nil {
			d.Incident.URL = detailLink(s.cfg.PlatformURL, d.Incident.URL)
		}
		row.Result = d
	}
	return nil
}
