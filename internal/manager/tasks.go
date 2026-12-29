package manager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/yaklang/omniel/internal/agent"
	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/pcapstore"
)

const (
	pollHold      = 25 * time.Second // below the agent's 30s poll timeout
	taskStartMax  = 30 * time.Second // probe must start answering within this
	maxProbeTasks = 8                // queued and running PCAP exports per probe
)

// task is a PCAP retrieval waiting for its probe. The probe's upload is
// handed to the waiting exporter through result; gone closes when the
// request is canceled or the exporter returns.
type task struct {
	agent.Task
	probe  string
	result chan taskResult
	gone   <-chan struct{}
}

type taskResult struct {
	class string    // agent.HeaderError, empty on success
	body  io.Reader // PCAP stream, or the error message
	done  chan bool // whether body was read to its end; closed when the exporter returns
}

var _ api.PCAPExporter = (*Manager)(nil)

// Export streams q's packets from the online probe that last logged the
// flow. It lets the manager reuse api.Server's PCAP route.
func (m *Manager) Export(ctx context.Context, dst io.Writer, q pcapstore.Query) error {
	cid := q.CommunityID
	if cid == "" && q.Tuple != nil {
		cid = q.Tuple.CommunityID()
	}
	probes, err := m.fleet.locate(ctx, cid, q)
	if err != nil {
		return err
	}
	m.mu.Lock()
	probe := probes[0] // all offline: report the most recent one
	for _, p := range probes {
		if m.online(m.live[p]) {
			probe = p
			break
		}
	}
	m.mu.Unlock()
	return m.ExportFrom(ctx, probe, dst, q)
}

// ExportFrom asks probe for q's packets and copies them to dst.
func (m *Manager) ExportFrom(ctx context.Context, probe string, dst io.Writer, q pcapstore.Query) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	t := &task{Task: agent.Task{ID: newID(), PCAP: q}, probe: probe, result: make(chan taskResult), gone: ctx.Done()}
	m.mu.Lock()
	lp := m.live[probe]
	if !m.online(lp) {
		m.mu.Unlock()
		return fmt.Errorf("probe %s is offline", probe)
	}
	if m.inFlightLocked(probe) >= maxProbeTasks {
		m.mu.Unlock()
		return fmt.Errorf("probe %s has too many PCAP requests in flight", probe)
	}
	select {
	case lp.queue <- t:
		m.tasks[t.ID] = t
	default:
		m.mu.Unlock()
		return fmt.Errorf("probe %s has too many PCAP requests queued", probe)
	}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.tasks, t.ID)
		m.mu.Unlock()
	}()

	var res taskResult
	select {
	case res = <-t.result:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(taskStartMax):
		return fmt.Errorf("probe %s did not answer the PCAP request", probe)
	}
	complete := false
	defer func() { res.done <- complete; close(res.done) }()
	if res.class != "" {
		msg, err := io.ReadAll(io.LimitReader(res.body, 4096))
		complete = err == nil && len(msg) < 4096
		if err != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return classError(res.class, string(msg))
	}
	var err error
	if q.VLAN != nil {
		// A probe of an earlier release ignores the VLAN and sends the
		// flow's packets from all of them.
		err = pcapstore.CopyVLAN(dst, res.body, *q.VLAN)
	} else {
		_, err = io.Copy(dst, res.body)
	}
	complete = err == nil
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func classError(class, msg string) error {
	switch class {
	case agent.ErrClassInvalid:
		return fmt.Errorf("%w: %s", pcapstore.ErrInvalidQuery, msg)
	case agent.ErrClassEvicted:
		return fmt.Errorf("%w: %s", pcapstore.ErrEvicted, msg)
	case agent.ErrClassMixed:
		return fmt.Errorf("%w: %s", pcapstore.ErrMixedLinks, msg)
	}
	return errors.New(msg)
}

// handlePoll hands the probe its next task, or 204 after pollHold.
func (m *Manager) handlePoll(w http.ResponseWriter, r *http.Request, name string) {
	m.mu.Lock()
	q := m.liveLocked(name).queue
	m.mu.Unlock()
	timer := time.NewTimer(pollHold)
	defer timer.Stop()
	for {
		select {
		case t := <-q:
			select {
			case <-t.gone: // requester gave up while queued
				continue
			default:
			}
			writeJSON(w, http.StatusOK, t.Task)
			return
		case <-timer.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// handleTaskResult pipes the probe's upload into the waiting exporter.
func (m *Manager) handleTaskResult(w http.ResponseWriter, r *http.Request, name string) {
	m.mu.Lock()
	t := m.tasks[r.PathValue("id")]
	m.mu.Unlock()
	if t == nil || t.probe != name {
		abortUpload(w, name)
		writeError(w, http.StatusNotFound, "unknown task")
		return
	}
	res := taskResult{class: r.Header.Get(agent.HeaderError), body: r.Body, done: make(chan bool, 1)}
	select {
	case t.result <- res:
	case <-t.gone:
		abortUpload(w, name)
		writeError(w, http.StatusGone, "requester gone")
		return
	}
	complete := false
	select {
	case complete = <-res.done:
	case <-r.Context().Done():
	case <-t.gone:
		select {
		case complete = <-res.done: // sent before gone closes when the exporter returns
		default:
		}
	}
	if !complete {
		abortUpload(w, name)
		<-res.done
	}
	w.WriteHeader(http.StatusNoContent)
}

// abortUpload fails pending and later reads of the request body. The exporter
// may be waiting for a stalled upload, and so would net/http, which drains an
// unread HTTP/1.1 body before it sends the response.
func abortUpload(w http.ResponseWriter, probe string) {
	if err := http.NewResponseController(w).SetReadDeadline(time.Now()); err != nil {
		slog.Warn("aborting a PCAP upload", "probe", probe, "err", err)
	}
}

// LiveSnapshot sums the latest heartbeats of the online probes, so the
// overview shows the fleet's live rates.
func (m *Manager) LiveSnapshot(context.Context) (*api.LiveMetrics, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out api.LiveMetrics
	var received float64
	for _, lp := range m.live {
		if !m.online(lp) {
			continue
		}
		hb := lp.hb
		out.PPS += hb.PPS
		out.BPS += hb.BPS
		out.CaptureCores += len(hb.Cores)
		received += hb.PPS / max(1-hb.DropRate, 1e-9)
		for _, c := range hb.Cores {
			out.DroppedPackets += c.Drops
			out.TotalFlows += c.Flows
			out.ActiveFlows += c.Active
		}
	}
	if received > 0 {
		out.DropRate = 1 - out.PPS/received
	}
	return &out, nil
}

func (m *Manager) inFlightLocked(probe string) int {
	n := 0
	for _, t := range m.tasks {
		if t.probe == probe {
			n++
		}
	}
	return n
}

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}
