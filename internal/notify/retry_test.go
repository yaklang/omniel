//go:build go1.25

package notify

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestRetryBackoffCap(t *testing.T) {
	// The module's Go 1.22 defaults use asynchronous timer channels.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",asynctimerchan=0")
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var attempts []time.Duration
		s := &stubSender{sendFn: func(context.Context, Notification) error {
			attempts = append(attempts, time.Since(start))
			if len(attempts) < 3 {
				return errors.New("retry")
			}
			return nil
		}}
		if err := sendWithRetry(context.Background(), s, Notification{}, time.Second, 2, 30*time.Second, nil); err != nil {
			t.Fatal(err)
		}
		if want := []time.Duration{0, maxRetryBackoff, 2 * maxRetryBackoff}; !slices.Equal(attempts, want) {
			t.Errorf("attempts at %v, want %v", attempts, want)
		}
	})
}
