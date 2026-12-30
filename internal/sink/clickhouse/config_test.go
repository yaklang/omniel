package clickhouse

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewRejectsTTLOutOfRange(t *testing.T) {
	for _, days := range []int{-1, 10001} {
		_, err := New(context.Background(), Config{Addr: []string{"127.0.0.1:1"}, TTLDays: days})
		if err == nil || !strings.Contains(err.Error(), "TTLDays") {
			t.Errorf("%d days: err %v", days, err)
		}
	}
}

func delayedCloseTCPListener(t *testing.T, hold time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			if hold > 0 {
				go func(c net.Conn) {
					time.Sleep(hold)
					c.Close()
				}(c)
			}
		}
	}()
	return ln.Addr().String()
}

// TestNewStartTimeout verifies that New enforces StartTimeout and caller
// context deadlines across single and multiple endpoints.
func TestNewStartTimeout(t *testing.T) {
	stalled := delayedCloseTCPListener(t, 0)
	partial := delayedCloseTCPListener(t, 120*time.Millisecond)
	for _, tc := range []struct {
		name         string
		addrs        []string
		startTimeout time.Duration
		ctxTimeout   time.Duration
		cancelAfter  time.Duration
		maxElapsed   time.Duration
	}{
		{
			name:         "single",
			addrs:        []string{stalled},
			startTimeout: 150 * time.Millisecond,
			maxElapsed:   300 * time.Millisecond,
		},
		{
			name:         "multiple_shared_budget",
			addrs:        []string{partial, stalled},
			startTimeout: 180 * time.Millisecond,
			maxElapsed:   260 * time.Millisecond,
		},
		{
			name:         "parent_deadline",
			addrs:        []string{stalled},
			startTimeout: 350 * time.Millisecond,
			ctxTimeout:   80 * time.Millisecond,
			maxElapsed:   220 * time.Millisecond,
		},
		{
			name:         "parent_cancel",
			addrs:        []string{stalled},
			startTimeout: 400 * time.Millisecond,
			cancelAfter:  60 * time.Millisecond,
			maxElapsed:   220 * time.Millisecond,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var cancel context.CancelFunc
			if tc.ctxTimeout > 0 {
				ctx, cancel = context.WithTimeout(ctx, tc.ctxTimeout)
				defer cancel()
			} else if tc.cancelAfter > 0 {
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				time.AfterFunc(tc.cancelAfter, cancel)
			}

			done := make(chan error, 1)
			begin := time.Now()
			go func() {
				s, err := New(ctx, Config{
					Addr:         tc.addrs,
					StartTimeout: tc.startTimeout,
				})
				if s != nil {
					s.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected timeout error, got nil")
				}
				if elapsed := time.Since(begin); elapsed > tc.maxElapsed {
					t.Fatalf("New took %s, want <= %s", elapsed, tc.maxElapsed)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("New still running after 2s (budget <= %s)", tc.maxElapsed)
			}
		})
	}
}
