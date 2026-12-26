package clickhouse

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/shark"
)

// downConn is a ClickHouse connection whose inserts fail.
type downConn struct {
	driver.Conn
	insert func(context.Context) error
}

func (c downConn) PrepareBatch(ctx context.Context, _ string, _ ...driver.PrepareBatchOption) (driver.Batch, error) {
	return nil, c.insert(ctx)
}

func (downConn) Close() error { return nil }

// Close returns within CloseTimeout and accounts for every row, whether
// ClickHouse refuses the queued batches or does not answer.
func TestCloseTimeout(t *testing.T) {
	const rows = 20
	for name, insert := range map[string]func(context.Context) error{
		"refused": func(context.Context) error { return errors.New("connection refused") },
		"hanging": func(context.Context) error { select {} }, // like a handshake without an answer
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(withDefaults(Config{BatchRows: 1, Writers: 1, QueueBatches: rows, CloseTimeout: 50 * time.Millisecond}), downConn{insert: insert})
			for range rows {
				if err := s.WriteFlow(0, &pipeline.FlowRecord{Transport: "tcp", SrcIP: "192.0.2.1", DstIP: "192.0.2.2"}); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- s.Close() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close still running after 2s")
			}
			if st := s.Stats(); st.FailedRows != rows || st.Rows+st.DroppedRows != 0 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// Rows still queued at Close are retried until CloseTimeout.
func TestCloseRetries(t *testing.T) {
	attempts := 0
	s := start(withDefaults(Config{Writers: 1}), downConn{insert: func(context.Context) error {
		attempts++
		return errors.New("connection refused")
	}})
	if err := s.WriteFlow(0, &pipeline.FlowRecord{Transport: "tcp", SrcIP: "192.0.2.1", DstIP: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 || s.Stats().FailedRows != 1 {
		t.Fatalf("%d attempts, stats %+v", attempts, s.Stats())
	}
}

// okConn accepts inserts once gate is closed.
type okConn struct {
	driver.Conn
	started chan struct{}
	gate    chan struct{}
}

func (c okConn) PrepareBatch(context.Context, string, ...driver.PrepareBatchOption) (driver.Batch, error) {
	select {
	case c.started <- struct{}{}:
	default:
	}
	<-c.gate
	return okBatch{}, nil
}

func (okConn) Close() error { return nil }

type okBatch struct{ driver.Batch }

func (okBatch) AppendStruct(any) error { return nil }
func (okBatch) Send() error            { return nil }

// Open rows that fill a batch at Close wait for queue space like the rest.
func TestCloseKeepsOpenRowsWhenQueueFull(t *testing.T) {
	conn := okConn{started: make(chan struct{}, 1), gate: make(chan struct{})}
	s := start(withDefaults(Config{BatchRows: 2, Writers: 1, QueueBatches: 1, FlushInterval: time.Hour, MaxBlock: time.Millisecond}), conn)
	flows := func() {
		for range 2 {
			if err := s.WriteFlow(0, &pipeline.FlowRecord{Transport: "tcp", SrcIP: "192.0.2.1", DstIP: "192.0.2.2"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	flows()
	<-conn.started // the writer is busy
	flows()        // the queue is full
	for id := range uint64(3) {
		if err := s.WriteEvent(0, &shark.Event{
			Protocol: "dns", Status: "decoded", Transport: "udp", Source: "192.0.2.1:5353", Destination: "192.0.2.53:53",
			Timestamp: time.Now(), TransactionID: id + 1, Fields: map[string]any{"ID": uint16(id), "Questions": []any{}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	time.AfterFunc(50*time.Millisecond, func() { close(conn.gate) })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Rows != 7 || st.DroppedRows+st.FailedRows != 0 {
		t.Fatalf("stats %+v", st)
	}
}
