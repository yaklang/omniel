package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/omniel/internal/api"
)

const (
	overlap = int64(15 * time.Minute)
	repeat  = int64(24 * time.Hour)
	oldest  = 7*repeat - int64(time.Hour)
	maxKeys = 100000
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
	Through                 int64
	Seen, Sent              map[string]int64
	Pending                 []queued
	Rows                    []recent
	Delivered               map[int64]int
	Last, Checked, Verified time.Time
	Verification            string
}

func (s *Service) stateFile() string { return filepath.Join(s.dir, "link-state.json") }
func (s *Service) readCursor(c config) (cursor, error) {
	var cur cursor
	b, err := os.ReadFile(s.stateFile())
	if err == nil {
		if json.Unmarshal(b, &cur) != nil {
			return cur, errState
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return cur, errState
	}
	if cur.Owner != c.owner() {
		cur = cursor{Owner: c.owner()}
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
	cur.expire(time.Now())
	return cur, nil
}
func (s *Service) checkpoint() error {
	s.cur.expire(time.Now())
	b, err := json.Marshal(s.cur)
	if err != nil || save(s.stateFile(), b) != nil {
		return errState
	}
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
func prune(m map[string]int64, cut int64) {
	for k, t := range m {
		if t < cut {
			delete(m, k)
		}
	}
	if len(m) <= maxKeys {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] < m[keys[j]] })
	for _, k := range keys[:len(keys)-maxKeys] {
		delete(m, k)
	}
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
						c.Seen[v.UID] = v.Row.Time.UnixNano()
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
					c.Seen[v.UID] = ts
					if v.Conversation != "" {
						c.Sent[v.Conversation] = ts
					}
					v.Row.Result.ID = ack.Events[i].ID
					c.Rows = append(c.Rows, v.Row)
				}
				sort.SliceStable(c.Rows, func(i, j int) bool { return c.Rows[i].Time.After(c.Rows[j].Time) })
				c.Rows = c.Rows[:min(200, len(c.Rows))]
				c.Last = time.Now().UTC()
				c.Delivered[c.Last.Unix()/60] += size
				c.Pending = c.Pending[size:]
			}
			if err := s.checkpoint(); err != nil {
				return err
			}
			break
		}
	}
	return nil
}

func (s *Service) window(ctx context.Context, r *round, start, end int64) error {
	if ctx.Err() != nil {
		return errors.New("上报超时，下轮继续")
	}
	f := api.AlertFilter{StartNs: start, EndNs: end, Page: 1, PageSize: 200}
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
		page, err = s.store.QueryAlerts(ctx, f)
		if err != nil {
			return errStore
		}
	}
	s.cur.Through = max(s.cur.Through, end)
	prune(s.cur.Seen, s.cur.Through-overlap)
	prune(s.cur.Sent, s.cur.Through-overlap-repeat)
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
			c.Seen[uid] = a.TimestampNs
			continue
		}
		v := queued{UID: uid, Row: recent{Time: time.Unix(0, a.TimestampNs).UTC(), Title: printable(a.Signature), Severity: a.Severity, Source: a.SrcIP, Raised: raised}}
		if !raised {
			v.Conversation = conversation(a)
			last, ok := sent[v.Conversation]
			if !ok {
				last, ok = c.Sent[v.Conversation]
			}
			if delta := a.TimestampNs - last; ok && delta > -repeat && delta < repeat {
				c.Seen[uid] = a.TimestampNs
				continue
			}
			sent[v.Conversation] = a.TimestampNs
		}
		v.Event, _ = json.Marshal(r.finding(ctx, a, uid, n, raised))
		if len(v.Event) > 64<<10 {
			c.Seen[uid] = a.TimestampNs
			r.warning = "已跳过超长告警"
			continue
		}
		c.Pending = append(c.Pending, v)
	}
	if len(c.Pending) == 0 {
		return nil
	}
	// Freeze the exact payload before the first attempt. More protocol
	// evidence may appear between a lost acknowledgement and a restart.
	if err := s.checkpoint(); err != nil {
		return err
	}
	return s.deliver(ctx, r)
}

func (s *Service) report(ctx context.Context, r *round, now time.Time) error {
	end := now.Add(-15 * time.Second).UnixNano()
	c := &s.cur
	if c.Through == 0 || c.Through > end {
		c.Through = end
	}
	if c.Through < end-oldest {
		r.warning = "已跳过超过七天的告警"
	}
	valid := c.Pending[:0]
	for _, v := range c.Pending {
		if v.Row.Time.UnixNano() >= end-oldest {
			valid = append(valid, v)
		} else {
			r.warning = "已跳过超过七天的告警"
		}
	}
	c.Pending = valid
	if err := s.deliver(ctx, r); err != nil {
		return err
	}
	return s.window(ctx, r, max(end-oldest, c.Through-overlap), end)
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
