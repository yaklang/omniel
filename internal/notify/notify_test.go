package notify

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yaklang/omniel/internal/detect"
)

type stubSender struct {
	mu      sync.Mutex
	got     []Notification
	sendFn  func(ctx context.Context, n Notification) error
	closed  atomic.Bool
	blockCh chan struct{}
}

func (s *stubSender) Send(ctx context.Context, n Notification) error {
	if s.blockCh != nil {
		select {
		case <-s.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.sendFn != nil {
		if err := s.sendFn(ctx, n); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.got = append(s.got, n)
	s.mu.Unlock()
	return nil
}

func (s *stubSender) Close() error {
	s.closed.Store(true)
	return nil
}

func (s *stubSender) snapshot() []Notification {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Notification, len(s.got))
	copy(out, s.got)
	return out
}

func sampleAlert(sig string, sev uint8, src, dst string) *detect.Alert {
	return &detect.Alert{
		TsNs:        time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC).UnixNano(),
		CommunityID: "1:testcommunityid==",
		Source:      detect.SourceRule,
		Type:        detect.TypeAlert,
		SignatureID: 9100005,
		Signature:   sig,
		Category:    "Lateral movement",
		Severity:    sev,
		Transport:   "tcp",
		SrcIP:       src,
		SrcPort:     54321,
		DstIP:       dst,
		DstPort:     445,
		AppProto:    "smb2",
		Detail:      "pipe=svcctl",
	}
}

func TestConfigYAMLAndValidation(t *testing.T) {
	raw := `
dedup_window: 30s
rate_limit: 20
rate_burst: 5
queue_size: 128
retry_max: 2
retry_backoff: 100ms
timeout: 3s
filter:
  min_severity: medium
  sources: [rule, suricata]
  signatures: ["^OMNIEL", "ET MALWARE"]
  exclude_signatures: ["benign"]
channels:
  - name: fs
    type: feishu
    url: http://127.0.0.1:18080/hook
    secret: topsecret
    filter:
      min_severity: "1"
  - name: wh
    type: webhook
    url: https://127.0.0.1:18443/alerts
    headers:
      X-Token: abc
  - name: sl
    type: syslog
    address: 127.0.0.1:1514
    network: tcp
    facility: 0
    framing: octet
`
	cfg := DefaultConfig()
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if cfg.Filter.MinSeverity != Severity(detect.SeverityMedium) {
		t.Fatalf("min_severity = %v, want medium", cfg.Filter.MinSeverity)
	}
	if cfg.Channels[0].Filter.MinSeverity != Severity(detect.SeverityHigh) {
		t.Fatalf("channel[0] min_severity = %v, want high", cfg.Channels[0].Filter.MinSeverity)
	}
	if cfg.Channels[2].Facility == nil || *cfg.Channels[2].Facility != 0 {
		t.Fatalf("syslog facility = %v, want 0", cfg.Channels[2].Facility)
	}

	badFac := 24
	invalidCases := []struct {
		name string
		cfg  Config
	}{
		{"negative dedup", Config{DedupWindow: -time.Second}},
		{"negative rate", Config{RateLimit: -1}},
		{"queue size above maximum", Config{QueueSize: 1<<20 + 1}},
		{"bad regex", Config{Filter: FilterConfig{Signatures: []string{"[unclosed"}}}},
		{"bad channel type", Config{Channels: []ChannelConfig{{Type: "email"}}}},
		{"missing webhook url", Config{Channels: []ChannelConfig{{Type: ChannelWebhook}}}},
		{"bad webhook scheme", Config{Channels: []ChannelConfig{{Type: ChannelFeishu, URL: "ftp://127.0.0.1/hook"}}}},
		{"bad syslog addr", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "no-port"}}}},
		{"bad syslog net", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "127.0.0.1:514", Network: "sctp"}}}},
		{"bad syslog facility", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "127.0.0.1:514", Facility: &badFac}}}},
		{"bad syslog framing", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "127.0.0.1:514", Network: "tcp", Framing: "magic"}}}},
		{"webhook port out of range", Config{Channels: []ChannelConfig{{Type: ChannelWebhook, URL: "http://127.0.0.1:99999/hook"}}}},
		{"feishu port zero", Config{Channels: []ChannelConfig{{Type: ChannelFeishu, URL: "http://127.0.0.1:0/hook"}}}},
		{"syslog port out of range", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "127.0.0.1:99999"}}}},
		{"syslog port zero", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "127.0.0.1:0"}}}},
		{"syslog port missing", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "127.0.0.1:"}}}},
		{"syslog service unknown", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: "127.0.0.1:no-such-service", Network: "tcp"}}}},
		{"webhook host missing", Config{Channels: []ChannelConfig{{Type: ChannelWebhook, URL: "http://:8080/hook"}}}},
		{"feishu host missing", Config{Channels: []ChannelConfig{{Type: ChannelFeishu, URL: "https://:8443/hook"}}}},
		{"syslog host missing", Config{Channels: []ChannelConfig{{Type: ChannelSyslog, Address: ":514"}}}},
		{"webhook header name", Config{Channels: []ChannelConfig{{Type: ChannelWebhook, URL: "http://127.0.0.1/hook", Headers: map[string]string{"Bad Header": "x"}}}}},
		{"webhook header value", Config{Channels: []ChannelConfig{{Type: ChannelWebhook, URL: "http://127.0.0.1/hook", Headers: map[string]string{"X-Token": "a\nb"}}}}},
	}
	for _, tc := range invalidCases {
		if err := tc.cfg.Validate(); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}
}

// An oversized queue is a configuration error and the maximum is usable.
func TestQueueSizeLimit(t *testing.T) {
	if d, err := New(Config{QueueSize: math.MaxInt}); err == nil {
		d.Close()
		t.Error("oversized queue accepted")
	}
	d, err := New(Config{QueueSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Error(err)
	}
}

// Every target the channels can send to passes.
func TestConfigValidTargets(t *testing.T) {
	for _, ch := range []ChannelConfig{
		{Type: ChannelWebhook, URL: "http://127.0.0.1"},
		{Type: ChannelWebhook, URL: "http://127.0.0.1:/hook"}, // the scheme's port
		{Type: ChannelWebhook, URL: "https://[::1]:65535/hook", Headers: map[string]string{"X-Token": "a b\tc", "x-empty": ""}},
		{Type: ChannelFeishu, URL: "http://127.0.0.1:1/hook", Headers: map[string]string{"not sent": ""}},
		{Type: ChannelSyslog, Address: "127.0.0.1:65535"},
		{Type: ChannelSyslog, Address: "[::1]:514", Network: " UDP "},
		{Type: ChannelSyslog, Address: "127.0.0.1:domain", Network: "tcp"},
	} {
		if err := (Config{Channels: []ChannelConfig{ch}}).Validate(); err != nil {
			t.Errorf("%+v: %v", ch, err)
		}
	}
}

func TestFilterRouting(t *testing.T) {
	chHigh := &stubSender{}
	chSuri := &stubSender{}

	cfg := Config{
		Filter: FilterConfig{
			MinSeverity:       Severity(detect.SeverityMedium),
			ExcludeSignatures: []string{"NOISE"},
		},
		Channels: []ChannelConfig{
			{Name: "high-only", Type: ChannelWebhook, Filter: FilterConfig{MinSeverity: Severity(detect.SeverityHigh)}},
			{Name: "suri-smb", Type: ChannelWebhook, Filter: FilterConfig{Sources: []string{detect.SourceSuricata}, Signatures: []string{"SMB|PsExec"}}},
		},
	}
	d, err := newDispatcher(cfg, []Sender{chHigh, chSuri}, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Low severity -> rejected by global filter
	_ = d.WriteAlert(sampleAlert("Low alert", detect.SeverityLow, "10.0.0.1", "10.0.0.2"))
	// 2. Excluded signature -> rejected by global filter
	_ = d.WriteAlert(sampleAlert("NOISE high alert", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
	// 3. Rule + High -> goes to chHigh only
	_ = d.WriteAlert(sampleAlert("Rule High", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
	// 4. Suricata + Medium + SMB -> goes to chSuri only
	a4 := sampleAlert("ET SMB exploit", detect.SeverityMedium, "10.0.0.3", "10.0.0.4")
	a4.Source = detect.SourceSuricata
	_ = d.WriteAlert(a4)
	// 5. Suricata + High + PsExec -> goes to both
	a5 := sampleAlert("ET PsExec activity", detect.SeverityHigh, "10.0.0.5", "10.0.0.6")
	a5.Source = detect.SourceSuricata
	_ = d.WriteAlert(a5)
	// 6. Rule + Medium -> passes global, matches neither channel -> filtered
	_ = d.WriteAlert(sampleAlert("Rule Medium", detect.SeverityMedium, "10.0.0.7", "10.0.0.8"))

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if got := len(chHigh.snapshot()); got != 2 {
		t.Fatalf("chHigh got %d notifications, want 2", got)
	}
	if got := len(chSuri.snapshot()); got != 2 {
		t.Fatalf("chSuri got %d notifications, want 2", got)
	}
	st := d.Stats()
	if st.Received != 6 || st.Filtered != 3 || st.Sent != 4 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestDedupAggregation(t *testing.T) {
	ch := &stubSender{}
	cfg := Config{
		DedupWindow: 80 * time.Millisecond,
		Channels:    []ChannelConfig{{Name: "test", Type: ChannelWebhook}},
	}
	d, err := newDispatcher(cfg, []Sender{ch}, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	baseTs := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC).UnixNano()
	// Send 5 alerts for the same (signature, srcIP, dstIP) with different src ports.
	for i := 0; i < 5; i++ {
		a := sampleAlert("SMB Lateral", detect.SeverityHigh, "10.1.1.10", "10.1.1.20")
		a.SrcPort = uint16(40000 + i)
		a.TsNs = baseTs + int64(i)*int64(time.Millisecond)
		_ = d.WriteAlert(a)
	}
	// Send 1 alert for a different destination host -> should emit immediately and not duplicate on expiry.
	_ = d.WriteAlert(sampleAlert("SMB Lateral", detect.SeverityHigh, "10.1.1.10", "10.1.1.21"))

	// Wait past dedup window so expiry flush triggers naturally.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(ch.snapshot()) >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	got := ch.snapshot()
	if len(got) != 3 {
		t.Fatalf("got %d notifications, want 3 (1 leading + 1 other host + 1 aggregated summary): %+v", len(got), got)
	}
	var sumFor20, countFor21 int
	var sawAgg bool
	for _, n := range got {
		switch n.Alert.DstIP {
		case "10.1.1.20":
			sumFor20 += n.Count
			if n.Count == 4 {
				sawAgg = true
				if n.FirstTsNs != baseTs+int64(time.Millisecond) || n.LastTsNs != baseTs+4*int64(time.Millisecond) {
					t.Errorf("agg window timestamps = [%d, %d], want [%d, %d]", n.FirstTsNs, n.LastTsNs, baseTs+int64(time.Millisecond), baseTs+4*int64(time.Millisecond))
				}
			}
		case "10.1.1.21":
			countFor21 += n.Count
		}
	}
	if sumFor20 != 5 || !sawAgg {
		t.Fatalf("expected 1+4=5 for 10.1.1.20 with Count=4 summary, got %+v", got)
	}
	if countFor21 != 1 {
		t.Fatalf("expected count 1 for 10.1.1.21, got %d", countFor21)
	}
	if st := d.Stats(); st.Deduped != 4 {
		t.Fatalf("deduped = %d, want 4", st.Deduped)
	}
}

func TestDedupFlushOnClose(t *testing.T) {
	ch := &stubSender{}
	cfg := Config{
		DedupWindow: time.Hour, // long window; Close must still flush aggregated repeats
		Channels:    []ChannelConfig{{Name: "test", Type: ChannelWebhook}},
	}
	d, err := newDispatcher(cfg, []Sender{ch}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = d.WriteAlert(sampleAlert("Repeat", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	got := ch.snapshot()
	if len(got) != 2 || got[0].Count != 1 || got[1].Count != 2 {
		t.Fatalf("expected [Count=1, Count=2], got %+v", got)
	}
}

func TestDedupMaxEntriesEviction(t *testing.T) {
	d := newDeduper(time.Minute, 2)
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	// Entry A: leading + 2 repeats
	a := *sampleAlert("SigA", detect.SeverityHigh, "10.0.0.1", "10.0.0.2")
	emit, deduped := d.add(a, t0)
	if len(emit) != 1 || deduped {
		t.Fatalf("entry A first: emit=%d deduped=%v", len(emit), deduped)
	}
	for i := 0; i < 2; i++ {
		if _, ded := d.add(a, t0.Add(time.Second)); !ded {
			t.Fatal("expected repeat of A to dedup")
		}
	}
	// Entry B: fills capacity (2)
	b := *sampleAlert("SigB", detect.SeverityHigh, "10.0.0.3", "10.0.0.4")
	_, _ = d.add(b, t0.Add(2*time.Second))

	// Entry C: forces eviction of oldest entry A, emitting A's aggregated summary (Count=2) plus C's leading (Count=1).
	c := *sampleAlert("SigC", detect.SeverityHigh, "10.0.0.5", "10.0.0.6")
	emit, deduped = d.add(c, t0.Add(3*time.Second))
	if deduped || len(emit) != 2 {
		t.Fatalf("eviction emit = %+v, deduped=%v; want 2 (A summary + C leading)", emit, deduped)
	}
	if emit[0].Alert.Signature != "SigA" || emit[0].Count != 2 || emit[1].Alert.Signature != "SigC" || emit[1].Count != 1 {
		t.Fatalf("unexpected eviction emissions: %+v", emit)
	}
}

func TestRateLimit(t *testing.T) {
	ch := &stubSender{}
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cfg := Config{
		RateLimit: 5,
		RateBurst: 2,
		Channels:  []ChannelConfig{{Name: "test", Type: ChannelWebhook}},
	}
	d, err := newDispatcher(cfg, []Sender{ch}, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		a := sampleAlert("Burst", detect.SeverityHigh, "10.0.0.1", "10.0.0.2")
		a.SignatureID = uint64(i + 1)
		_ = d.WriteAlert(a)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(ch.snapshot()); got != 2 {
		t.Fatalf("sent %d, want 2 (burst)", got)
	}
	if st := d.Stats(); st.RateLimited != 8 {
		t.Fatalf("rate_limited = %d, want 8", st.RateLimited)
	}
}

func TestQueueOverflowNonBlocking(t *testing.T) {
	blockCh := make(chan struct{})
	ch := &stubSender{blockCh: blockCh}
	cfg := Config{
		QueueSize: 2,
		Timeout:   time.Second,
		Channels:  []ChannelConfig{{Name: "slow", Type: ChannelWebhook}},
	}
	d, err := newDispatcher(cfg, []Sender{ch}, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				a := sampleAlert("Flood", detect.SeverityHigh, "10.0.0.1", "10.0.0.2")
				a.SignatureID = uint64(id*100 + i)
				if err := d.WriteAlert(a); err != nil {
					t.Errorf("WriteAlert returned error: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("WriteAlert blocked: took %v", elapsed)
	}

	// Shut down with short deadline while sender is still blocked.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_ = d.CloseContext(ctx)
	close(blockCh)

	st := d.Stats()
	if st.Received != 200 {
		t.Fatalf("received = %d, want 200", st.Received)
	}
	if st.Dropped == 0 {
		t.Fatalf("expected dropped > 0 on small queue under flood, stats=%+v", st)
	}
	if !ch.closed.Load() {
		t.Fatalf("sender was not closed")
	}
}

func TestBoundedRetry(t *testing.T) {
	t.Run("transient succeeds on retry", func(t *testing.T) {
		var attempts atomic.Int32
		ch := &stubSender{
			sendFn: func(ctx context.Context, n Notification) error {
				if attempts.Add(1) < 3 {
					return errors.New("temporary outage")
				}
				return nil
			},
		}
		cfg := Config{
			RetryMax:     3,
			RetryBackoff: 5 * time.Millisecond,
			Timeout:      time.Second,
			Channels:     []ChannelConfig{{Name: "flaky", Type: ChannelWebhook}},
		}
		d, err := newDispatcher(cfg, []Sender{ch}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		_ = d.WriteAlert(sampleAlert("Flaky", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		st := d.Stats()
		if st.Sent != 1 || st.Retried != 2 || st.Failed != 0 {
			t.Fatalf("unexpected stats: %+v", st)
		}
	})

	t.Run("exhausted retries fail bounded", func(t *testing.T) {
		var attempts atomic.Int32
		ch := &stubSender{
			sendFn: func(ctx context.Context, n Notification) error {
				attempts.Add(1)
				return errors.New("still down")
			},
		}
		cfg := Config{
			RetryMax:     2,
			RetryBackoff: 5 * time.Millisecond,
			Timeout:      time.Second,
			Channels:     []ChannelConfig{{Name: "down", Type: ChannelWebhook}},
		}
		d, err := newDispatcher(cfg, []Sender{ch}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		_ = d.WriteAlert(sampleAlert("Down", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3 (1 initial + 2 retries)", got)
		}
		st := d.Stats()
		if st.Sent != 0 || st.Retried != 2 || st.Failed != 1 {
			t.Fatalf("unexpected stats: %+v", st)
		}
	})

	t.Run("permanent error does not retry", func(t *testing.T) {
		var attempts atomic.Int32
		ch := &stubSender{
			sendFn: func(ctx context.Context, n Notification) error {
				attempts.Add(1)
				return permanentError{err: errors.New("bad request")}
			},
		}
		cfg := Config{
			RetryMax:     3,
			RetryBackoff: 5 * time.Millisecond,
			Timeout:      time.Second,
			Channels:     []ChannelConfig{{Name: "perm", Type: ChannelWebhook}},
		}
		d, err := newDispatcher(cfg, []Sender{ch}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		_ = d.WriteAlert(sampleAlert("BadReq", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
		st := d.Stats()
		if st.Retried != 0 || st.Failed != 1 {
			t.Fatalf("unexpected stats: %+v", st)
		}
	})
}

type recordingSink struct {
	mu     sync.Mutex
	alerts []*detect.Alert
	mutate bool
	err    error
}

func (r *recordingSink) WriteAlert(a *detect.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mutate {
		a.Signature = "mutated"
	}
	cp := *a
	r.alerts = append(r.alerts, &cp)
	return r.err
}

func TestTeeSink(t *testing.T) {
	primary := &recordingSink{mutate: true}
	secondary := &recordingSink{err: errors.New("secondary fail")}

	sink := TeeSink(primary, nil, secondary)
	a := sampleAlert("Original", detect.SeverityHigh, "10.0.0.1", "10.0.0.2")
	if err := sink.WriteAlert(a); err != nil {
		t.Fatalf("secondary error leaked through TeeSink: %v", err)
	}
	if len(primary.alerts) != 1 || len(secondary.alerts) != 1 {
		t.Fatalf("counts primary=%d secondary=%d, want 1,1", len(primary.alerts), len(secondary.alerts))
	}
	if secondary.alerts[0].Signature != "Original" {
		t.Fatalf("primary mutation leaked into secondary: %q", secondary.alerts[0].Signature)
	}

	// Primary error must propagate while secondary still receives the alert.
	wantErr := errors.New("clickhouse down")
	primaryErrSink := &recordingSink{err: wantErr}
	sec2 := &recordingSink{}
	if err := TeeSink(primaryErrSink, sec2).WriteAlert(sampleAlert("Keep", detect.SeverityMedium, "1.1.1.1", "2.2.2.2")); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
	if len(sec2.alerts) != 1 {
		t.Fatalf("secondary did not receive alert when primary errored")
	}

	// No secondaries returns primary directly.
	if got := TeeSink(primary, nil); got != primary {
		t.Fatalf("TeeSink with no active secondaries should return primary directly")
	}
}

type batchSink struct {
	recordingSink
	err error
}

func (b *batchSink) WriteAlerts(context.Context, string, []*detect.Alert) error { return b.err }

// Alerts are notified once, without waiting for the primary to store them.
func TestTeeSinkBatch(t *testing.T) {
	primary, secondary := &batchSink{err: errors.New("unavailable")}, &recordingSink{mutate: true}
	sink := TeeSink(primary, secondary).(detect.BatchSink)
	batch := []*detect.Alert{sampleAlert("One", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"), sampleAlert("Two", detect.SeverityHigh, "10.0.0.1", "10.0.0.2")}
	for _, want := range []error{primary.err, primary.err, nil} {
		primary.err = want
		if err := sink.WriteAlerts(context.Background(), "a", batch); err != want {
			t.Fatalf("err = %v, want %v", err, want)
		}
		if len(secondary.alerts) != 2 || batch[0].Signature != "One" {
			t.Fatalf("%d alerts copied, first %q", len(secondary.alerts), batch[0].Signature)
		}
	}
	if err := sink.WriteAlerts(context.Background(), "b", batch[:1]); err != nil || len(secondary.alerts) != 3 {
		t.Fatalf("%d alerts copied, err %v", len(secondary.alerts), err)
	}
}
