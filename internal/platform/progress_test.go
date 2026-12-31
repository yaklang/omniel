package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/api"
)

// Generate only the requested page. Pairs share a timestamp and the whole
// stream fits inside the overlap, even after the extra alert arrives.
type busyStore struct {
	api.Store
	start     int64
	n, budget int
}

func (m *busyStore) at(i int) int64 { return m.start + int64(i/2)*int64(11*time.Millisecond) }
func (m *busyStore) QueryAlerts(_ context.Context, f api.AlertFilter) (api.AlertPageResult, error) {
	if m.budget <= 0 {
		return api.AlertPageResult{}, context.DeadlineExceeded
	}
	lo := sort.Search(m.n, func(i int) bool { return m.at(i) >= f.StartNs })
	hi := sort.Search(m.n, func(i int) bool { return m.at(i) > f.EndNs })
	var p api.AlertPageResult
	p.Total = hi - lo
	if p.Total <= f.PageSize {
		for i := lo; i < hi; i++ {
			p.Items = append(p.Items, api.Alert{Type: "alert", Source: "rule", SeverityNum: 1, SignatureID: uint64(i + 1), TimestampNs: m.at(i)})
		}
		m.budget -= p.Total
	}
	return p, nil
}

type eventSink struct{ seen map[string]bool }

func (p *eventSink) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var ack bytes.Buffer
	ack.WriteString(`{"events":[`)
	for i, line := range bytes.Split(bytes.TrimSpace(body), []byte("\n")) {
		var event struct{ Metadata struct{ UID string } }
		if json.Unmarshal(line, &event) != nil || event.Metadata.UID == "" || p.seen[event.Metadata.UID] {
			return nil, errors.New("invalid or repeated event")
		}
		p.seen[event.Metadata.UID] = true
		if i > 0 {
			ack.WriteByte(',')
		}
		fmt.Fprintf(&ack, `{"line":%d,"id":"%s"}`, i+1, testGroup)
	}
	ack.WriteString("]}")
	return &http.Response{StatusCode: 202, Body: io.NopCloser(&ack)}, nil
}

func TestDenseOverlapResumesAfterRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("large alert stream")
	}
	dir := t.TempDir()
	now := time.Now().UTC()
	store := &busyStore{start: now.Add(-15 * time.Minute).UnixNano(), n: 150000}
	sink := &eventSink{seen: map[string]bool{}}
	cfg := config{PlatformURL: testOrigin, Grants: []grant{testGrant(fakeToken, "alerts")}, Least: 3}
	open := func() *Service {
		s := New(dir, "test", true, store, nil, nil)
		if err := s.activate(cfg); err != nil {
			t.Fatal(err)
		}
		s.client = &http.Client{Transport: sink}
		return s
	}
	s := open()
	for i := 0; i < 6; i++ {
		old := s.cur.Through
		store.budget = 38000
		if i == 5 {
			store.budget = store.n + 1
		}
		err := s.report(context.Background(), &round{}, now)
		wantErr := i < 3 || i == 4
		if wantErr && err != errStore || !wantErr && err != nil {
			t.Fatalf("round %d: %v (%d delivered)", i, err, len(sink.seen))
		}
		if i != 1 {
			if err := s.checkpoint(); err != nil {
				t.Fatal(err)
			}
		}
		// Restart once with only the in-flight delta and again after pruning.
		s = open()
		if s.cur.Through < old || i < 4 && s.cur.Through == old {
			t.Fatalf("round %d made no progress", i)
		}
		if i == 0 && !strings.Contains(s.status.warnings(now, false), "上报落后") {
			t.Fatal("no lag warning")
		}
		if i == 2 {
			if s.cur.Floor < store.start || len(s.cur.Seen) > maxKeys {
				t.Fatal("no replay floor")
			}
			store.n++
		}
		if i >= 3 && (s.status.warnings(now, false) != "" || len(sink.seen) != store.n) {
			t.Fatalf("did not catch up: %d", len(sink.seen))
		}
	}
}

func TestPruneWholeTimestamp(t *testing.T) {
	m := map[string]int64{"a": 1, "b": 1, "c": 1}
	for i := 0; i < maxKeys-1; i++ {
		m[fmt.Sprint(i)] = 2
	}
	if prune(m, 0, 0) != 0 || len(m) != maxKeys+2 {
		t.Fatal("evicted an unfinished timestamp")
	}
	if prune(m, 0, 1) != 1 || len(m) != maxKeys-1 {
		t.Fatal("split a timestamp")
	}
}

func TestCorruptCursorRecovery(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, "test", true, &memoryStore{}, nil, nil)
	initialLink(t, s)
	if err := os.WriteFile(s.stateFile(), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UnixNano()
	s = New(dir, "test", true, &memoryStore{}, nil, nil)
	files, _ := filepath.Glob(s.stateFile() + ".corrupt-*")
	if s.broken || !s.recovered || s.cur.Floor < start || len(files) != 1 {
		t.Fatal("cursor not recovered")
	}
	if b, err := os.ReadFile(files[0]); err != nil || string(b) != "broken" {
		t.Fatal("corrupt state lost")
	}
	initialLink(t, s)
	if s = New(dir, "test", true, &memoryStore{}, nil, nil); s.broken || s.recovered || s.cur.Floor < start {
		t.Fatal("recovery did not survive relinking")
	}
}

func TestDirectionTimeBudget(t *testing.T) {
	a := api.Alert{SrcIP: "192.0.2.1", SrcPort: 443}
	m := &memoryStore{flows: []api.Flow{{SrcIP: a.SrcIP, SrcPort: a.SrcPort, TCPFlagsS2C: 0x1a}}}
	r := round{store: m, cache: map[lookupKey]connection{}}
	for i := 0; i < 250; i++ {
		a.CommunityID = fmt.Sprint(i)
		if ok, _, _ := r.connection(context.Background(), a).opened(a); !ok || r.limited {
			t.Fatalf("query %d was skipped", i)
		}
	}
	r.directionTime = roundTimeout / 2
	if ok, _, _ := r.connection(context.Background(), a).opened(a); !ok {
		t.Fatal("cached evidence unavailable")
	}
	a.CommunityID = "over budget"
	if ok, _, _ := r.connection(context.Background(), a).opened(a); ok || !r.limited {
		t.Fatal("direction budget ignored")
	}
	// Forwarded requests have a budget of their own: neither kind uses up the other's.
	proxied := api.Alert{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 443, XFF: "8.8.8.8", CommunityID: "proxied"}
	m.flows[0].SrcIP = proxied.SrcIP
	if ok, _, _ := r.connection(context.Background(), proxied).opened(proxied); !ok || r.forwardedTime == 0 {
		t.Fatal("forwarded request used the direct budget")
	}
	r.directionTime, r.forwardedTime, r.limited = 0, forwardedShare, false
	proxied.CommunityID = "over budget too"
	if ok, _, _ := r.connection(context.Background(), proxied).opened(proxied); ok || !r.limited || r.directionTime != 0 {
		t.Fatal("forwarded budget ignored")
	}
	st := status{Enabled: true, Alerts: true, limited: r.limited}
	if !strings.Contains(st.warnings(time.Now(), false), "方向未知") {
		t.Fatal("missing direction warning")
	}
}

func TestReportTimeoutMessages(t *testing.T) {
	store := &memoryStore{alerts: []api.Alert{{Type: "alert", SeverityNum: 1, TimestampNs: time.Now().Add(-time.Minute).UnixNano()}}}
	s := New(t.TempDir(), "test", true, store, nil, nil)
	if err := s.activate(config{PlatformURL: testOrigin, Grants: []grant{testGrant(fakeToken, "alerts")}, Least: 3}); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	defer close(release)
	s.client = fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	s.client.Timeout = 200 * time.Millisecond
	s.poll(context.Background())
	if s.status.Error != errTimeout.Error() {
		t.Fatalf("response timeout: %s", s.status.Error)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	s.poll(ctx)
	if s.status.Error != errRound.Error() || len(s.cur.Pending) != 1 {
		t.Fatalf("round timeout: %s", s.status.Error)
	}
}

type interruptedBurst struct {
	*memoryStore
	interrupt bool
}

func (m *interruptedBurst) QueryAlerts(ctx context.Context, f api.AlertFilter) (api.AlertPageResult, error) {
	if m.interrupt && f.Page == 2 {
		m.interrupt = false
		return api.AlertPageResult{}, context.DeadlineExceeded
	}
	return m.memoryStore.QueryAlerts(ctx, f)
}

func TestResumeInsideTimestampAndSevenDayBoundary(t *testing.T) {
	now := time.Now()
	cutoff := now.Add(-7 * 24 * time.Hour).UnixNano()
	store := &interruptedBurst{memoryStore: &memoryStore{}, interrupt: true}
	for i := 0; i < 450; i++ {
		store.alerts = append(store.alerts, api.Alert{TimestampNs: cutoff, Type: "alert", SeverityNum: 1, SignatureID: uint64(i + 1)})
	}
	store.alerts = append(store.alerts, api.Alert{TimestampNs: cutoff - 1, Type: "alert", SeverityNum: 1})
	dir := t.TempDir()
	sink := &eventSink{seen: map[string]bool{}}
	open := func() *Service {
		s := New(dir, "test", true, store, nil, nil)
		if err := s.activate(config{PlatformURL: testOrigin, Grants: []grant{testGrant(fakeToken, "alerts")}, Least: 3}); err != nil {
			t.Fatal(err)
		}
		s.client = &http.Client{Transport: sink}
		return s
	}
	s := open()
	s.cur.Through = cutoff - 1
	r := &round{}
	if s.report(context.Background(), r, now) != errStore || r.warning == "" || len(sink.seen) != 200 || s.checkpoint() != nil {
		t.Fatal("first page did not stop at the expected boundary")
	}
	s = open()
	if s.cur.Next != cutoff || s.cur.Page != 2 {
		t.Fatal("lost position inside timestamp")
	}
	if err := s.report(context.Background(), &round{}, now); err != nil || len(sink.seen) != 450 {
		t.Fatalf("timestamp replay: %v, delivered %d", err, len(sink.seen))
	}
}

type incompleteSessions struct{ *memoryStore }

func (m incompleteSessions) QueryProtocols(context.Context, api.ProtocolFilter) (api.PageResult[api.ProtocolLog], error) {
	return api.PageResult[api.ProtocolLog]{Total: 1}, nil
}

func TestUnknownDirectionIsOnlyAWarning(t *testing.T) {
	alert := api.Alert{TimestampNs: time.Now().Add(-time.Minute).UnixNano(), Type: "alert", SeverityNum: 1,
		Transport: "tcp", CommunityID: "example", SrcIP: "8.8.8.8", DstIP: "192.0.2.1"}
	store := incompleteSessions{&memoryStore{alerts: []api.Alert{alert}}}
	s := New(t.TempDir(), "test", true, store, nil, nil)
	if err := s.activate(config{PlatformURL: testOrigin, Grants: []grant{testGrant(fakeToken, "alerts")}, Least: 3}); err != nil {
		t.Fatal(err)
	}
	s.client = fakeClient(t, &fakePlatform{t: t})
	s.poll(context.Background())
	if s.status.Error != "" || s.status.Reporting.Count != 1 || !strings.Contains(s.status.warnings(time.Now(), false), "方向未知") {
		t.Fatalf("unexpected delivery status: %q, %q", s.status.Error, s.status.warnings(time.Now(), false))
	}
	s.poll(context.Background())
	if s.status.warnings(time.Now(), false) != "" {
		t.Fatal("direction warning persisted into a clean round")
	}
}

func TestFleetReplaysAfterProbeCatchesUp(t *testing.T) {
	now := time.Now()
	east := now
	var offline time.Time
	dir := t.TempDir()
	store := &memoryStore{}
	sink := &eventSink{seen: map[string]bool{}}
	open := func() *Service {
		s := New(dir, "test", true, store, nil, func([]byte) {})
		s.ProbeAlertsUntil = func() map[string]time.Time {
			return map[string]time.Time{"east": east, "west": now, "offline": offline}
		}
		if err := s.activate(config{PlatformURL: testOrigin, Grants: []grant{testGrant(fakeToken, "alerts")}, Least: 3}); err != nil {
			t.Fatal(err)
		}
		s.client = &http.Client{Transport: sink}
		return s
	}
	s := open()
	check := func(want int) {
		t.Helper()
		if err := s.report(context.Background(), &round{}, now); err != nil {
			t.Fatal(err)
		}
		if err := s.checkpoint(); err != nil {
			t.Fatal(err)
		}
		if len(sink.seen) != want {
			t.Fatalf("delivered %d alerts, want %d", len(sink.seen), want)
		}
	}
	alert := func(probe string) api.Alert {
		return api.Alert{Probe: probe, Type: "alert", Source: "suricata", SeverityNum: 1, TimestampNs: now.UnixNano()}
	}
	check(0)
	now = now.Add(time.Minute)
	late := alert("east")
	now = now.Add(time.Minute)
	store.alerts = append(store.alerts, alert("west"))
	now = now.Add(time.Minute)
	check(1)
	now = now.Add(25 * time.Minute)
	check(1)
	s = open()
	east = time.Time{}
	check(1)
	store.alerts = append(store.alerts, late)
	east = now
	s.store = &busyStore{} // Interrupt the widened scan before its first page.
	if err := s.report(context.Background(), &round{}, now); err != errStore || s.checkpoint() != nil {
		t.Fatal("failed to checkpoint the interrupted replay")
	}
	s = open()
	check(2)
	check(2)

	expired := alert("offline")
	now = now.Add(8 * 24 * time.Hour)
	check(2)
	store.alerts = append(store.alerts, expired)
	offline = now
	check(2)
}

func TestFleetReplayKeepsConversationAfterRestart(t *testing.T) {
	dir := t.TempDir()
	first := time.Now().Add(-27 * time.Hour)
	alert := api.Alert{Probe: "west", Type: "alert", Source: "suricata", SeverityNum: 3, TimestampNs: first.UnixNano()}
	store := &memoryStore{alerts: []api.Alert{alert}}
	sink := &eventSink{seen: map[string]bool{}}
	now := first.Add(time.Minute)
	east := now
	open := func() *Service {
		s := New(dir, "test", true, store, nil, func([]byte) {})
		s.ProbeAlertsUntil = func() map[string]time.Time {
			return map[string]time.Time{"east": east, "west": now}
		}
		if err := s.activate(config{PlatformURL: testOrigin, Grants: []grant{testGrant(fakeToken, "alerts")}, Least: 5}); err != nil {
			t.Fatal(err)
		}
		s.client = &http.Client{Transport: sink}
		return s
	}
	s := open()
	poll := func(wantErr error) {
		t.Helper()
		if err := s.report(context.Background(), &round{}, now); err != wantErr {
			t.Fatalf("report: %v, want %v", err, wantErr)
		}
		if err := s.checkpoint(); err != nil {
			t.Fatal(err)
		}
	}
	poll(nil)
	now = first.Add(time.Hour)
	east = now
	poll(nil)
	now = first.Add(27 * time.Hour)
	poll(nil)

	// The first alert precedes the replay, but is within a day of the late one.
	alert.Probe, alert.TimestampNs = "east", first.Add(2*time.Hour).UnixNano()
	store.alerts = append(store.alerts, alert)
	east = now
	s.store = &busyStore{}
	poll(errStore)
	s = open()
	if err := s.report(context.Background(), &round{}, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.cur.Seen[identity(alert)]; !ok {
		t.Fatal("late alert was not replayed")
	}
	if len(sink.seen) != 1 || !sink.seen[identity(store.alerts[0])] {
		t.Fatalf("delivered %d alerts, want only the first", len(sink.seen))
	}
}
