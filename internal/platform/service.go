package platform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/auth"
	"github.com/yaklang/omniel/internal/intel"
)

const feedName = intel.PlatformName

type status struct {
	URL             string            `json:"url"`
	Group           string            `json:"group"`
	Name            string            `json:"name"`
	Error           string            `json:"error"`
	Managed         bool              `json:"managed"`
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

// Only the worker and configuration changes take op. Neither storage reads
// nor network calls hold the status lock or run in the capture pipeline.
type Service struct {
	dir, version    string
	tls, fleet      bool
	store           api.Store
	client          *http.Client
	feed            *intel.PlatformFeed
	publish         func([]byte)
	op              sync.Mutex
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
	c, managed, err := deployment()
	s.managed = managed
	if !managed {
		c, err = s.load()
	}
	if err == nil && c.PlatformURL != "" {
		if !c.Disabled {
			s.client, err = client()
		}
		if err == nil {
			err = s.activate(c)
		}
	}
	if err != nil {
		s.broken = true
		s.status.Error = err.Error()
	}
	s.status.Managed = managed
	s.status.LookupAvailable = tls && !s.fleet
	return s
}

func (s *Service) activate(c config) error {
	cur, err := s.readCursor(c)
	if err != nil {
		return err
	}
	s.cfg = c
	s.cur = cur
	s.lastPull = time.Time{}
	s.pullError = nil
	s.lookup.Store(nil)
	_, _ = s.feed.Replace(nil)
	if s.publish != nil {
		s.publish(nil)
	}
	active := !c.Disabled
	if active && c.LookupToken != "" && s.tls && !s.fleet {
		s.lookup.Store(&c.LookupToken)
	}
	s.mu.Lock()
	s.status = status{URL: c.PlatformURL, Name: c.Name, Group: c.Group.Name, Managed: s.managed, Enabled: active, Least: c.Least, Rules: c.Rules, AlertsOnly: c.AlertsOnly,
		Alerts: c.grant("alerts").Token != "", Intel: c.grant("intel").Token != "", LookupAvailable: s.tls && !s.fleet, Lookup: s.lookup.Load() != nil}
	s.mu.Unlock()
	s.refresh(nil)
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
	st.Rows = append([]recent{}, s.cur.Rows...)
	st.Reporting = activity{Last: s.cur.Last, Minutes: s.cur.Delivered}.view(time.Now())
	st.Verified = s.cur.Verified
	st.Verification = s.cur.Verification
}

func (s *Service) pull(ctx context.Context, now time.Time) error {
	s.lastPull = now
	_, csv, err := s.request(ctx, s.cfg.PlatformURL, "intel?format=csv", s.cfg.grant("intel"), nil)
	if err != nil {
		return err
	}
	count, err := s.feed.Replace(csv)
	if err != nil {
		return errors.New("情报格式错误或情报源重名")
	}
	if s.publish != nil {
		s.publish(csv)
	}
	s.mu.Lock()
	s.status.Indicators = count
	s.status.Synced = now
	s.mu.Unlock()
	return nil
}

func (s *Service) poll(ctx context.Context) {
	s.op.Lock()
	defer s.op.Unlock()
	if s.cfg.PlatformURL == "" || s.cfg.Disabled || s.broken {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	now := time.Now().UTC()
	var failure error
	record := func(err error) {
		if failure == nil {
			failure = err
		}
	}
	if s.cfg.grant("intel").Token != "" {
		if now.Sub(s.lastPull) >= time.Minute {
			s.pullError = s.pull(ctx, now)
		}
		record(s.pullError)
	}
	if g := s.cfg.grant("alerts"); g.Token != "" {
		r := &round{store: s.store, cache: map[lookupKey]connection{}}
		if !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt) {
			record(errExpired)
		} else {
			err := s.report(ctx, r, now)
			record(err)
			if err == nil {
				record(s.dispositions(ctx, now))
			}
			if r.warning != "" {
				record(errors.New(r.warning))
			}
		}
		record(s.checkpoint())
	}
	s.refresh(failure)
	if failure != nil && ctx.Err() != context.Canceled {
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
		if !s.op.TryLock() {
			write(w, 409, object{"error": "正在同步，请稍后重试"})
			return
		}
		err := s.change(r.Context(), in.Action, in.settings)
		s.op.Unlock()
		if err != nil {
			write(w, 400, object{"error": err.Error()})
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
	view.Queries = view.Queries.view(time.Now())
	s.mu.Unlock()
	write(w, 200, view)
}

func (s *Service) change(ctx context.Context, action string, in settings) error {
	if s.managed {
		return errors.New("由部署配置，不能在这里改")
	}
	if action != "link" && (s.cfg.PlatformURL == "" || s.broken) {
		return errSettings
	}
	if action != "disable" && (in.Least < 1 || in.Least > 5) {
		return errors.New("请选择起报等级")
	}
	if !validRules(in.Rules) {
		return errors.New("规则设置无效")
	}
	c := s.cfg
	a, err := s.key(action == "link" && c.PlatformURL == "")
	if err != nil {
		return errSettings
	}
	switch action {
	case "link":
		if s.client == nil {
			s.client, err = client()
			if err != nil {
				return err
			}
		}
		c, err = s.exchange(ctx, in)
		if err != nil {
			return err
		}
	case "settings":
		if c.Disabled {
			return errSettings
		}
	case "disable":
		c.Disabled = true
		c.LookupToken = ""
	default:
		return errors.New("操作无效")
	}
	if action != "disable" {
		c.Least = in.Least
		c.AlertsOnly = in.AlertsOnly
		c.Rules = in.Rules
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
	s.broken = false
	return nil
}
