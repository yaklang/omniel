package clickhouse

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/yaklang/omniel/internal/pipeline"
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
