package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/yaklang/shark"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
)

// eventFanout hands every event and flow record to each sink in order.
type eventFanout []pipeline.EventSink

func (f eventFanout) WriteEvent(core int, e *shark.Event) error {
	var errs []error
	for _, s := range f {
		errs = append(errs, s.WriteEvent(core, e))
	}
	return errors.Join(errs...)
}

func (f eventFanout) WriteFlow(core int, r *pipeline.FlowRecord) error {
	var errs []error
	for _, s := range f {
		errs = append(errs, s.WriteFlow(core, r))
	}
	return errors.Join(errs...)
}

func (f eventFanout) Close() error {
	var errs []error
	for _, s := range f {
		errs = append(errs, s.Close())
	}
	return errors.Join(errs...)
}

// logAlerts writes alerts to the log until ClickHouse stores them.
type logAlerts struct{}

func (logAlerts) WriteAlert(a *detect.Alert) error {
	slog.Warn("alert", "source", a.Source, "type", a.Type, "sid", a.SignatureID, "signature", a.Signature,
		"severity", a.Severity, "community_id", a.CommunityID, "transport", a.Transport,
		"src", a.SrcIP, "sport", a.SrcPort, "dst", a.DstIP, "dport", a.DstPort, "detail", a.Detail)
	return nil
}

// liveStats samples capture counters once per interval and serves the
// latest rates to the API.
type liveStats struct {
	engine *capture.Engine
	mu     sync.Mutex
	prev   capture.CoreStats
	at     time.Time
	cur    api.LiveMetrics
}

func newLiveStats(e *capture.Engine) *liveStats {
	return &liveStats{engine: e, at: time.Now(), cur: api.LiveMetrics{CaptureCores: len(e.Stats())}}
}

func (s *liveStats) LiveSnapshot(context.Context) (*api.LiveMetrics, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.cur
	return &m, nil
}

// sample computes rates since the previous sample and returns the totals.
func (s *liveStats) sample(now time.Time) capture.CoreStats {
	var t capture.CoreStats
	for _, c := range s.engine.Stats() {
		t.Add(c)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dt := now.Sub(s.at).Seconds()
	packets, drops := t.Packets-s.prev.Packets, t.Drops-s.prev.Drops
	s.cur.PPS = float64(packets) / dt
	s.cur.BPS = float64(t.Bytes-s.prev.Bytes) * 8 / dt
	s.cur.DropRate = 0
	if packets+drops > 0 {
		s.cur.DropRate = float64(drops) / float64(packets+drops)
	}
	s.cur.DroppedPackets = t.Drops
	s.cur.TotalFlows = t.Flows
	s.prev, s.at = t, now
	return t
}
