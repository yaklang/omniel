package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/omniel/internal/detect"
)

// Stats snapshots notification dispatcher counters.
type Stats struct {
	Received    uint64
	Filtered    uint64
	Deduped     uint64
	RateLimited uint64
	Dropped     uint64
	Sent        uint64
	Failed      uint64
	Retried     uint64
}

type atomicStats struct {
	received    atomic.Uint64
	filtered    atomic.Uint64
	deduped     atomic.Uint64
	rateLimited atomic.Uint64
	dropped     atomic.Uint64
	sent        atomic.Uint64
	failed      atomic.Uint64
	retried     atomic.Uint64
}

func (s *atomicStats) snapshot() Stats {
	return Stats{
		Received:    s.received.Load(),
		Filtered:    s.filtered.Load(),
		Deduped:     s.deduped.Load(),
		RateLimited: s.rateLimited.Load(),
		Dropped:     s.dropped.Load(),
		Sent:        s.sent.Load(),
		Failed:      s.failed.Load(),
		Retried:     s.retried.Load(),
	}
}

type channelRunner struct {
	name   string
	filter *alertFilter
	sender Sender
	in     chan Notification
}

// Dispatcher asynchronously filters, deduplicates, rate-limits and delivers
// alerts to configured channels. It implements detect.AlertSink and never
// blocks callers on network I/O.
type Dispatcher struct {
	cfg        Config
	global     *alertFilter
	channels   []*channelRunner
	deduper    *deduper
	limiter    *rateLimiter
	httpClient *http.Client
	now        func() time.Time

	mu         sync.RWMutex
	closed     bool
	queue      chan detect.Alert
	routerDone chan struct{}

	sendCtx    context.Context
	sendCancel context.CancelFunc
	workerWG   sync.WaitGroup

	stats atomicStats
}

var _ detect.AlertSink = (*Dispatcher)(nil)

// New builds and starts a Dispatcher for cfg. Call Close to flush pending
// notifications and stop background goroutines.
func New(cfg Config) (*Dispatcher, error) {
	return newDispatcher(cfg, nil, time.Now)
}

func newDispatcher(cfg Config, customSenders []Sender, now func() time.Time) (*Dispatcher, error) {
	if customSenders == nil {
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
	}
	cfg = cfg.withDefaults()
	if now == nil {
		now = time.Now
	}

	global, err := compileFilter(cfg.Filter)
	if err != nil {
		return nil, fmt.Errorf("notify.filter: %w", err)
	}

	httpClient := newHTTPClient()

	channels := make([]*channelRunner, 0, len(cfg.Channels))
	for i, chCfg := range cfg.Channels {
		cf, err := compileFilter(chCfg.Filter)
		if err != nil {
			return nil, fmt.Errorf("notify.channels[%d].filter: %w", i, err)
		}
		var s Sender
		if customSenders != nil && i < len(customSenders) {
			s = customSenders[i]
		} else {
			s, err = buildSender(chCfg, httpClient)
			if err != nil {
				return nil, fmt.Errorf("notify.channels[%d]: %w", i, err)
			}
		}
		name := chCfg.Name
		if name == "" {
			name = fmt.Sprintf("%s#%d", strings.ToLower(strings.TrimSpace(chCfg.Type)), i)
		}
		channels = append(channels, &channelRunner{
			name:   name,
			filter: cf,
			sender: s,
			in:     make(chan Notification, cfg.QueueSize),
		})
	}

	sendCtx, sendCancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		cfg:        cfg,
		global:     global,
		channels:   channels,
		deduper:    newDeduper(cfg.DedupWindow, maxDedupEntries),
		limiter:    newRateLimiter(cfg.RateLimit, cfg.RateBurst, now()),
		httpClient: httpClient,
		now:        now,
		queue:      make(chan detect.Alert, cfg.QueueSize),
		routerDone: make(chan struct{}),
		sendCtx:    sendCtx,
		sendCancel: sendCancel,
	}

	for _, ch := range d.channels {
		d.workerWG.Add(1)
		go d.runChannel(ch)
	}
	go d.runRouter()
	return d, nil
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// newHTTPClient follows 307/308 redirects on the same host and port.
// Only an HTTP to HTTPS upgrade may change ports, from 80 to 443.
// HTTPS redirects must stay on HTTPS.
func newHTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			last := via[len(via)-1].URL
			from, to := effectivePort(last), effectivePort(req.URL)
			upgrade := last.Scheme == "http" && req.URL.Scheme == "https" && from == "80" && to == "443"
			if len(via) >= 10 || req.Method != http.MethodPost ||
				!strings.EqualFold(req.URL.Hostname(), last.Hostname()) ||
				from != to && !upgrade ||
				last.Scheme == "https" && req.URL.Scheme != "https" {
				return http.ErrUseLastResponse
			}
			// net/http resets a custom Host on absolute redirects.
			if first := via[0]; first.Host != first.URL.Host {
				req.Host = first.Host
			}
			return nil
		},
		Transport: &http.Transport{
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
		},
	}
}

func buildSender(cfg ChannelConfig, client *http.Client) (Sender, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case ChannelFeishu:
		return newFeishuSender(cfg, client), nil
	case ChannelWebhook:
		return newWebhookSender(cfg, client), nil
	case ChannelSyslog:
		return newSyslogSender(cfg), nil
	default:
		return nil, fmt.Errorf("unsupported channel type %q", cfg.Type)
	}
}

// WriteAlert enqueues a copy of a for asynchronous delivery. It is safe for
// concurrent use, never blocks, and drops alerts with a counter increment
// when the queue is full.
func (d *Dispatcher) WriteAlert(a *detect.Alert) error {
	if a == nil {
		return nil
	}
	d.stats.received.Add(1)
	if !d.matchesAny(a) {
		d.stats.filtered.Add(1)
		return nil
	}
	cp := *a

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil
	}
	select {
	case d.queue <- cp:
	default:
		d.stats.dropped.Add(1)
	}
	d.mu.RUnlock()
	return nil
}

func (d *Dispatcher) matchesAny(a *detect.Alert) bool {
	if len(d.channels) == 0 || !d.global.match(a) {
		return false
	}
	for _, ch := range d.channels {
		if ch.filter.match(a) {
			return true
		}
	}
	return false
}

func (d *Dispatcher) runRouter() {
	defer func() {
		for _, ch := range d.channels {
			close(ch.in)
		}
		close(d.routerDone)
	}()

	var (
		ticker *time.Ticker
		tickC  <-chan time.Time
	)
	if d.cfg.DedupWindow > 0 {
		interval := d.cfg.DedupWindow / 4
		if interval < 10*time.Millisecond {
			interval = 10 * time.Millisecond
		}
		if interval > time.Second {
			interval = time.Second
		}
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		tickC = ticker.C
	}

	for {
		select {
		case a, ok := <-d.queue:
			if !ok {
				d.dispatchBatch(d.deduper.flushAll(), d.now())
				return
			}
			now := d.now()
			batch, deduped := d.deduper.add(a, now)
			if deduped {
				d.stats.deduped.Add(1)
			}
			if len(batch) > 0 {
				d.dispatchBatch(batch, now)
			}
		case <-tickC:
			now := d.now()
			if batch := d.deduper.flushExpired(now); len(batch) > 0 {
				d.dispatchBatch(batch, now)
			}
		}
	}
}

func (d *Dispatcher) dispatchBatch(batch []Notification, now time.Time) {
	for _, n := range batch {
		if !d.limiter.allow(now) {
			d.stats.rateLimited.Add(1)
			continue
		}
		for _, ch := range d.channels {
			if !ch.filter.match(&n.Alert) {
				continue
			}
			select {
			case ch.in <- n:
			default:
				d.stats.dropped.Add(1)
			}
		}
	}
}

func (d *Dispatcher) runChannel(ch *channelRunner) {
	defer d.workerWG.Done()
	for n := range ch.in {
		err := sendWithRetry(
			d.sendCtx,
			ch.sender,
			n,
			d.cfg.Timeout,
			d.cfg.RetryMax,
			d.cfg.RetryBackoff,
			func() { d.stats.retried.Add(1) },
		)
		if err != nil {
			d.stats.failed.Add(1)
			slog.Warn("notify delivery failed", "channel", ch.name, "signature", n.Alert.Signature, "count", n.Count, "err", err)
			continue
		}
		d.stats.sent.Add(1)
	}
}

// Stats returns a snapshot of dispatcher counters.
func (d *Dispatcher) Stats() Stats {
	return d.stats.snapshot()
}

// Close flushes queued and aggregated alerts, waits up to defaultCloseWait
// for in-flight deliveries, and closes channel backends.
func (d *Dispatcher) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCloseWait)
	defer cancel()
	return d.CloseContext(ctx)
}

// CloseContext behaves like Close with a caller-supplied shutdown deadline.
func (d *Dispatcher) CloseContext(ctx context.Context) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	close(d.queue)
	d.mu.Unlock()

	<-d.routerDone

	done := make(chan struct{})
	go func() {
		d.workerWG.Wait()
		close(done)
	}()

	var waitErr error
	select {
	case <-done:
	case <-ctx.Done():
		waitErr = ctx.Err()
		d.sendCancel()
		<-done
	}
	d.sendCancel()

	var errs []error
	if waitErr != nil {
		errs = append(errs, waitErr)
	}
	for _, ch := range d.channels {
		errs = append(errs, ch.sender.Close())
	}
	d.httpClient.CloseIdleConnections()
	return errors.Join(errs...)
}

// FanoutSink decorates a primary detect.AlertSink (e.g. ClickHouse) so every
// alert is also copied to secondary sinks (e.g. a Dispatcher). Primary errors
// are returned to the caller; secondary errors are logged and never fail or
// block primary storage.
type FanoutSink struct {
	primary     detect.AlertSink
	secondaries []detect.AlertSink
	batch       string // token of the last WriteAlerts
}

var _ detect.BatchSink = (*FanoutSink)(nil)

// TeeSink wraps primary with one or more non-nil secondary AlertSinks. If no
// non-nil secondary is provided, primary is returned directly.
func TeeSink(primary detect.AlertSink, secondaries ...detect.AlertSink) detect.AlertSink {
	var active []detect.AlertSink
	for _, s := range secondaries {
		if s != nil {
			active = append(active, s)
		}
	}
	if len(active) == 0 {
		return primary
	}
	return &FanoutSink{primary: primary, secondaries: active}
}

func (f *FanoutSink) WriteAlert(a *detect.Alert) error {
	if a == nil {
		return nil
	}
	// Copy before passing to primary so each sink owns its own Alert value.
	cp := *a
	var primaryErr error
	if f.primary != nil {
		primaryErr = f.primary.WriteAlert(a)
	}
	f.copy(&cp)
	return primaryErr
}

func (f *FanoutSink) copy(a *detect.Alert) {
	for _, s := range f.secondaries {
		sc := *a
		if err := s.WriteAlert(&sc); err != nil {
			slog.Warn("secondary alert sink error", "err", err)
		}
	}
}

// WriteAlerts copies the alerts to the secondary sinks at the first call with
// token, whether or not the primary can store them yet.
func (f *FanoutSink) WriteAlerts(ctx context.Context, token string, alerts []*detect.Alert) error {
	if token != f.batch {
		f.batch = token
		for _, a := range alerts {
			f.copy(a)
		}
	}
	if p, ok := f.primary.(detect.BatchSink); ok {
		return p.WriteAlerts(ctx, token, alerts)
	}
	if f.primary == nil {
		return nil
	}
	for _, a := range alerts {
		cp := *a
		if err := f.primary.WriteAlert(&cp); err != nil {
			return err
		}
	}
	return nil
}
