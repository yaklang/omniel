package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/auth"
	"github.com/yaklang/omniel/internal/intel"
)

const roundTimeout = 50 * time.Second
const feedName = intel.PlatformName

type status struct {
	through         int64
	limited         bool
	incomplete      bool
	URL             string            `json:"url"`
	Group           string            `json:"group"`
	Name            string            `json:"name"`
	Error           string            `json:"error"`
	Managed         bool              `json:"managed"`
	Locked          []string          `json:"locked"`
	Local           bool              `json:"local"`
	Warning         string            `json:"warning,omitempty"`
	Enabled         bool              `json:"enabled"`
	Least           int               `json:"least"`
	AlertsOnly      bool              `json:"alertsOnly"`
	Rules           map[string]string `json:"rules"`
	Alerts          bool              `json:"alerts"`
	Reporting       activity          `json:"reporting"`
	LookupAvailable bool              `json:"lookupAvailable"`
	Lookup          bool              `json:"lookup"`
	Queries         activity          `json:"queries"`
	Intel           bool              `json:"intel"`
	Indicators      int               `json:"indicators"`
	Synced          time.Time         `json:"synced"`
	Verified        time.Time         `json:"verified"`
	Verification    string            `json:"verification"`
	Rows            []recent          `json:"rows"`
}

// The worker and a configuration writer have exclusive access to cfg and cur.
// mu protects their handoff and the status snapshot, never network or disk I/O.
type Service struct {
	// AlertsUntil, if set before Run, returns the time up to which alerts are
	// in the store. Later ones are reported once it has moved on.
	AlertsUntil func() time.Time
	// ProbeAlertsUntil reports each fleet reader's progress independently.
	ProbeAlertsUntil func() map[string]time.Time

	dir, version    string
	tls, fleet      bool
	store           api.Store
	client          *http.Client
	feed            *intel.PlatformFeed
	publish         func([]byte)
	changing        bool
	recovered       bool
	cancelPoll      context.CancelFunc
	pollDone        chan struct{}
	local, override config
	cfg             config
	cur             cursor
	managed, broken bool
	pullError       error
	lastPull        time.Time
	wake            chan struct{}
	slots           chan struct{}
	lookup          atomic.Pointer[string]
	mu              sync.Mutex
	status          status
}

func New(dir, version string, tls bool, store api.Store, feed *intel.PlatformFeed, publish func([]byte)) *Service {
	s := &Service{dir: dir, version: version, tls: tls, store: store, feed: feed, publish: publish, fleet: publish != nil, wake: make(chan struct{}, 1), slots: make(chan struct{}, 4)}
	override, managed, err := deployment()
	s.managed, s.override = managed, override
	var local config
	if err == nil {
		local, err = s.load()
		if managed && local.PlatformURL != override.PlatformURL {
			local = config{}
		}
	}
	if err == nil {
		c := s.effective(local)
		if c.PlatformURL != "" && !c.Disabled {
			s.client, err = client()
		}
		if err == nil && c.PlatformURL != "" {
			err = s.activate(local)
		} else if c.PlatformURL == "" {
			// Deployment-only grants may have been removed while stopped.
			if _, statErr := os.Stat(s.intelFile()); statErr == nil {
				err = s.clearFeed()
			}
		}
	}
	if err != nil {
		s.broken = true
		s.status.Error = err.Error()
	}
	s.status.Managed = managed
	s.status.Locked = override.capabilities()
	s.status.LookupAvailable = tls && !s.fleet
	return s
}

func (s *Service) activate(local config) error {
	local = local.without(s.override)
	c := s.effective(local)
	cur := s.cur
	if cur.Owner != c.owner() {
		var err error
		cur, err = s.readCursor(c)
		if err != nil {
			return err
		}
	}
	active := !c.Disabled
	same := active && !s.cfg.Disabled && c.PlatformURL == s.cfg.PlatformURL && c.Group.ID == s.cfg.Group.ID
	keepFeed := same && c.has("intel") && c.feedID() == s.cfg.feedID()
	if !keepFeed || c.grant("intel").Token != s.cfg.grant("intel").Token {
		s.lastPull = time.Time{}
		s.pullError = nil
	}
	keepLookup := same && c.LookupToken != "" && c.LookupToken == s.cfg.LookupToken
	if !keepLookup {
		if active && c.LookupToken != "" && s.tls && !s.fleet {
			s.lookup.Store(&c.LookupToken)
		} else {
			s.lookup.Store(nil)
		}
	}
	st := status{
		URL: c.PlatformURL, Name: c.Name, Group: c.Group.Name, Managed: s.managed, Locked: s.override.capabilities(),
		Local: !local.Disabled && len(local.capabilities()) > 0, Enabled: active,
		Least: c.Least, Rules: c.Rules, AlertsOnly: c.AlertsOnly,
		Alerts: c.has("alerts"), Intel: c.has("intel"), LookupAvailable: s.tls && !s.fleet, Lookup: s.lookup.Load() != nil,
	}
	var feedErr error
	if !keepFeed {
		feedErr = s.restoreFeed(c, &st)
	}
	s.local, s.cfg, s.cur = local, c, cur
	s.mu.Lock()
	if keepFeed {
		st.Synced, st.Indicators = s.status.Synced, s.status.Indicators
	}
	if keepLookup {
		st.Queries = s.status.Queries
	}
	s.status = st
	s.mu.Unlock()
	s.refresh(feedErr)
	return nil
}

func (s *Service) refresh(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.status
	st.Error = ""
	if err != nil {
		st.Error = err.Error()
	}
	st.through = s.cur.Through
	st.Rows = append([]recent{}, s.cur.Rows...)
	st.Reporting = activity{Last: s.cur.Last, Minutes: s.cur.Delivered}.view(time.Now())
	st.Verified = s.cur.Verified
	st.Verification = s.cur.Verification
}

func (s *Service) poll(ctx context.Context) {
	s.mu.Lock()
	if s.changing || s.pollDone != nil || s.cfg.PlatformURL == "" || s.cfg.Disabled || s.broken {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, roundTimeout)
	s.cancelPoll = cancel
	s.pollDone = make(chan struct{})
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		close(s.pollDone)
		s.pollDone = nil
		s.cancelPoll = nil
		s.mu.Unlock()
	}()
	now := time.Now().UTC()
	var failure error
	record := func(err error) {
		if failure == nil && err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				err = errRound
			}
			failure = err
		}
	}
	if s.cfg.grant("intel").Token != "" {
		if now.Sub(s.lastPull) >= time.Minute {
			err := s.pull(ctx, now)
			if ctx.Err() == context.Canceled {
				s.lastPull = time.Time{}
				return
			}
			s.pullError = err
		}
		record(s.pullError)
	}
	if g := s.cfg.grant("alerts"); g.Token != "" {
		r := &round{store: s.store, cache: map[lookupKey]connection{}}
		if !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt) {
			record(errExpired)
		} else {
			err := s.report(ctx, r, now)
			s.mu.Lock()
			s.status.limited = r.limited
			s.status.incomplete = r.incomplete
			s.mu.Unlock()
			record(err)
			if err == nil && ctx.Err() == nil {
				record(s.dispositions(ctx, now))
			}
			if r.warning != "" {
				record(errors.New(r.warning))
			}
		}
		record(s.checkpoint())
	}
	if ctx.Err() == context.Canceled {
		return
	}
	s.refresh(failure)
	if failure != nil {
		slog.Warn("OpenXDR sync", "reason", failure)
	}
}

func (s *Service) Run(ctx context.Context) {
	for ctx.Err() == nil {
		s.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-time.After(30 * time.Second):
		}
	}
}

func write(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *Service) Handler(guard *auth.Service, next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/platform", s.handle)
	mux.Handle("/", next)
	return guard.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/query" {
			s.traffic(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}

func (s *Service) handle(w http.ResponseWriter, r *http.Request) {
	_, role, ok := auth.UserFromContext(r.Context())
	if !ok || role != auth.RoleAdmin {
		write(w, 403, object{"error": "需要管理员权限"})
		return
	}
	if r.Method == http.MethodPost {
		var in struct {
			settings
			Action string
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
			write(w, 400, object{"error": "配置无效"})
			return
		}
		if err := s.change(r.Context(), in.Action, in.settings); err != nil {
			status := 400
			if errors.Is(err, errBusy) {
				status = 409
			}
			write(w, status, object{"error": err.Error()})
			return
		}
		select {
		case s.wake <- struct{}{}:
		default:
		}
	} else if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	s.mu.Lock()
	view := s.status
	now := time.Now()
	view.Queries = view.Queries.view(now)
	view.Warning = view.warnings(now, s.recovered)
	s.recovered = false
	s.mu.Unlock()
	write(w, 200, view)
}

func (st status) warnings(now time.Time, recovered bool) string {
	var messages []string
	if st.Warning != "" {
		messages = append(messages, st.Warning)
	}
	if recovered {
		messages = append(messages, "上报记录损坏，已重新开始")
	}
	if st.Enabled && st.Alerts {
		if lag := now.Sub(time.Unix(0, st.through)); st.through != 0 && lag > 5*time.Minute {
			messages = append(messages, fmt.Sprintf("上报落后 %d 分钟", int(lag/time.Minute)))
		}
		if st.limited {
			messages = append(messages, "方向查询时间已用完，部分告警方向未知")
		} else if st.incomplete {
			messages = append(messages, "部分会话不完整，方向未知")
		}
	}
	return strings.Join(messages, "。")
}

var errBusy = errors.New("正在更新配置，请稍后重试")

func (s *Service) change(ctx context.Context, action string, in settings) error {
	// Reserve the next turn before interrupting the poll. Its checkpoint
	// must finish before we can replace credentials or switch groups.
	s.mu.Lock()
	if s.changing {
		s.mu.Unlock()
		return errBusy
	}
	s.changing = true
	done := s.pollDone
	if done != nil {
		s.cancelPoll()
	}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.changing = false; s.mu.Unlock() }()
	if done != nil {
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-ctx.Done():
			return errBusy
		case <-timer.C:
			return errBusy
		}
	}
	if ctx.Err() != nil {
		return errBusy
	}
	if s.managed && s.override.PlatformURL == "" {
		return errSettings
	}
	c := s.local
	if action != "link" && (c.Disabled || s.broken || len(c.capabilities()) == 0) {
		return errSettings
	}
	if action == "link" {
		h, err := parseCode(in.Code)
		if err != nil {
			return err
		}
		if err = s.preflight(h); err != nil {
			return err
		}
		if in.Least == 0 {
			in.Least = 3
		}
	}
	if action != "disable" && (in.Least < 1 || in.Least > 5) {
		return errors.New("请选择起报等级")
	}
	if !validRules(in.Rules) {
		return errors.New("规则设置无效")
	}
	if action == "settings" && !c.has("alerts") {
		return errors.New("告警上报未接入或由部署配置")
	}
	a, err := s.key(action == "link" && c.PlatformURL == "")
	if err != nil {
		return errSettings
	}
	var warning string
	switch action {
	case "link":
		if s.client == nil {
			s.client, err = client()
			if err != nil {
				return err
			}
		}
		var next config
		next, warning, err = s.exchange(ctx, in)
		if err != nil {
			return err
		}
		if next.has("alerts") {
			next.Least, next.AlertsOnly, next.Rules = in.Least, in.AlertsOnly, in.Rules
		}
		c = next.merge(c)
		if len(c.capabilities()) == 0 {
			return errors.New("未启用回查，请重新生成接入码")
		}
	case "settings":
		c.Least, c.AlertsOnly, c.Rules = in.Least, in.AlertsOnly, in.Rules
	case "disable":
		c.Disabled = true
		c.LookupToken = ""
	default:
		return errors.New("操作无效")
	}
	if err = s.persist(c, a); err != nil {
		return err
	}
	if err = s.activate(c); err != nil {
		s.broken = true
		s.lookup.Store(nil)
		s.refresh(err)
		return err
	}
	s.mu.Lock()
	s.status.Warning = warning
	s.mu.Unlock()
	s.broken = false
	return nil
}
