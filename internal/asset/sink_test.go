package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/yaklang/omniel/internal/pipeline"
)

// insertConn is a ClickHouse connection whose inserts run insert.
type insertConn struct {
	driver.Conn
	insert func(context.Context) (driver.Batch, error)
}

func (c insertConn) PrepareBatch(ctx context.Context, _ string, _ ...driver.PrepareBatchOption) (driver.Batch, error) {
	return c.insert(ctx)
}

func (insertConn) Close() error { return nil }

type okBatch struct{ driver.Batch }

func (okBatch) AppendStruct(any) error { return nil }
func (okBatch) Send() error            { return nil }

func writeFlow(t *testing.T, s *Sink, src string) {
	t.Helper()
	ns := t0.UnixNano()
	if err := s.WriteFlow(0, &pipeline.FlowRecord{Transport: "tcp", SrcIP: src, DstIP: "10.0.0.2", FirstSeenNs: ns, LastSeenNs: ns}); err != nil {
		t.Fatal(err)
	}
}

// Close shares CloseTimeout between a flush under way and the last one, and
// reports the rows neither could write.
func TestSinkCloseTimeout(t *testing.T) {
	for name, wait := range map[string]func(context.Context){
		"until cancelled":  func(ctx context.Context) { <-ctx.Done() },
		"ignoring context": func(context.Context) { select {} }, // like a handshake without an answer
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			started := make(chan struct{}, 10)
			s := start(SinkConfig{FlushInterval: time.Millisecond, CloseTimeout: 50 * time.Millisecond}, insertConn{insert: func(ctx context.Context) (driver.Batch, error) {
				started <- struct{}{}
				wait(ctx)
				return nil, ctx.Err()
			}})
			writeFlow(t, s, "10.0.0.1")
			<-started
			writeFlow(t, s, "10.0.0.3")
			done := make(chan error, 1)
			go func() { done <- s.Close() }()
			select {
			case err := <-done:
				if err == nil {
					t.Error("Close reported no lost rows")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Close still running after 5s")
			}
			if s.Failed() != 2 {
				t.Errorf("%d rows failed", s.Failed())
			}
		})
	}
}

// Close lets a slow flush finish and writes what was collected meanwhile.
func TestSinkCloseWritesRest(t *testing.T) {
	started, gate := make(chan struct{}, 10), make(chan struct{})
	s := start(SinkConfig{FlushInterval: time.Millisecond, CloseTimeout: time.Minute}, insertConn{insert: func(context.Context) (driver.Batch, error) {
		started <- struct{}{}
		<-gate
		return okBatch{}, nil
	}})
	writeFlow(t, s, "10.0.0.1")
	<-started
	writeFlow(t, s, "10.0.0.3")
	time.AfterFunc(20*time.Millisecond, func() { close(gate) })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if hosts, _ := s.Drain(); len(hosts) != 0 || s.Failed() != 0 || len(started) == 0 {
		t.Fatalf("%d hosts left, %d rows failed, %d more inserts", len(hosts), s.Failed(), len(started))
	}
}

// Close reports a last flush that ClickHouse refuses.
func TestSinkCloseReportsFailedFlush(t *testing.T) {
	s := start(SinkConfig{FlushInterval: time.Hour, CloseTimeout: time.Minute}, insertConn{insert: func(context.Context) (driver.Batch, error) {
		return nil, errors.New("connection refused")
	}})
	writeFlow(t, s, "10.0.0.1")
	if err := s.Close(); err == nil {
		t.Fatal("Close reported no lost rows")
	}
}
