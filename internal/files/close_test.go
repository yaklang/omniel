package files

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// flakyConn fails the first failures inserts and takes the rest.
type flakyConn struct {
	driver.Conn
	failures, attempts int
}

func (c *flakyConn) PrepareBatch(context.Context, string, ...driver.PrepareBatchOption) (driver.Batch, error) {
	c.attempts++
	if c.attempts <= c.failures {
		return nil, errors.New("connection refused")
	}
	return okBatch{}, nil
}

func (*flakyConn) Close() error { return nil }

type okBatch struct{ driver.Batch }

func (okBatch) AppendStruct(any) error { return nil }
func (okBatch) Send() error            { return nil }

// Close retries the last flush; rows it cannot insert are counted as failed
// and reported.
func TestStoreCloseFlush(t *testing.T) {
	for name, c := range map[string]struct {
		failures int
		want     StoreStats
	}{
		"recovers":    {1, StoreStats{Inserted: 2}},
		"stays down":  {1000, StoreStats{Failed: 2}},
		"no failures": {0, StoreStats{Inserted: 2}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := startStore(StoreConfig{Database: "omniel", FlushInterval: time.Hour, MaxBuffered: 10}, &flakyConn{failures: c.failures})
			for range 2 {
				if err := s.WriteFile(&Row{}); err != nil {
					t.Fatal(err)
				}
			}
			err := s.Close()
			if st := s.Stats(); st != c.want {
				t.Errorf("stats %+v, want %+v", st, c.want)
			}
			if (err != nil) != (c.want.Failed > 0) {
				t.Errorf("Close: %v", err)
			}
		})
	}
}

// Rows of a failed insert count towards MaxBuffered until they are stored.
func TestStoreBufferLimit(t *testing.T) {
	s := &Store{conn: &flakyConn{failures: 2}, limit: 3}
	write := func(n int) (accepted int) {
		for range n {
			if s.WriteFile(&Row{}) == nil {
				accepted++
			}
		}
		return accepted
	}
	for i, want := range []struct {
		accepted int
		stats    StoreStats
	}{
		{2, StoreStats{}},
		{1, StoreStats{Dropped: 1}},
		{0, StoreStats{Dropped: 3, Inserted: 3}},
		{2, StoreStats{Dropped: 3, Inserted: 5}},
	} {
		if got := write(2); got != want.accepted {
			t.Errorf("round %d: %d rows accepted, want %d", i, got, want.accepted)
		}
		s.flush(context.Background())
		if st := s.Stats(); st != want.stats {
			t.Errorf("round %d: %+v, want %+v", i, st, want.stats)
		}
	}
}
