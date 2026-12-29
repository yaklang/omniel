package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/pcapstore"
)

type boundedTaskNode struct {
	started  chan struct{}
	release  chan struct{}
	inFlight atomic.Int32
	peak     atomic.Int32
	finished atomic.Int32
}

func (n *boundedTaskNode) Status(context.Context) Heartbeat                { return Heartbeat{} }
func (n *boundedTaskNode) Apply(ManagedConfig) ([]string, error)           { return nil, nil }
func (n *boundedTaskNode) ExportPCAP(ctx context.Context, dst io.Writer, _ pcapstore.Query) error {
	cur := n.inFlight.Add(1)
	for {
		p := n.peak.Load()
		if cur <= p || n.peak.CompareAndSwap(p, cur) {
			break
		}
	}
	defer func() {
		n.inFlight.Add(-1)
		n.finished.Add(1)
	}()
	select {
	case n.started <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-n.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	_, err := io.WriteString(dst, "pcap")
	return err
}

func TestPollTasksLimitsConcurrency(t *testing.T) {
	const totalTasks = 16
	var issued atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == PathTasks:
			n := issued.Add(1)
			if n > totalTasks {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Task{ID: fmt.Sprintf("t%d", n), PCAP: pcapstore.Query{CommunityID: "1:x"}})
		case r.Method == http.MethodPost:
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{base: base, client: srv.Client()}
	node := &boundedTaskNode{
		started: make(chan struct{}, totalTasks),
		release: make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.pollTasks(ctx, node)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	wait := time.After(5 * time.Second)
	for i := range 8 {
		select {
		case <-node.started:
		case <-wait:
			t.Fatalf("only %d tasks started", i)
		}
	}

	// Give the poller a brief window to pull extra tasks if it were unbounded.
	time.Sleep(30 * time.Millisecond)
	if peak := node.peak.Load(); peak > 8 {
		close(node.release)
		t.Fatalf("peak concurrent tasks on probe = %d, want <= 8", peak)
	}

	close(node.release)
	deadline := time.Now().Add(5 * time.Second)
	for node.finished.Load() < totalTasks && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := node.finished.Load(); got != totalTasks {
		t.Fatalf("finished %d tasks, want %d", got, totalTasks)
	}
	if peak := node.peak.Load(); peak > 8 {
		t.Fatalf("peak concurrent tasks across full run = %d, want <= 8", peak)
	}
}
