package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/yaklang/omniel/internal/detect"
)

// Notification is one outbound alert delivery, representing either a single
// alert (Count == 1) or an aggregated deduplication window (Count > 1).
type Notification struct {
	Alert     detect.Alert `json:"alert"`
	Count     int          `json:"count"`
	FirstTsNs int64        `json:"first_ts_ns"`
	LastTsNs  int64        `json:"last_ts_ns"`
}

// Sender delivers notifications to one channel backend.
type Sender interface {
	Send(ctx context.Context, n Notification) error
	Close() error
}

// permanentError marks a delivery error that should not be retried (e.g.
// HTTP 4xx configuration or authentication errors).
type permanentError struct {
	err error
}

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func isPermanent(err error) bool {
	var pe permanentError
	return errors.As(err, &pe)
}

func sendWithRetry(ctx context.Context, s Sender, n Notification, timeout time.Duration, retryMax int, backoff time.Duration, onRetry func()) error {
	var lastErr error
	wait := backoff
	for attempt := 0; attempt <= retryMax; attempt++ {
		if attempt > 0 {
			if onRetry != nil {
				onRetry()
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			wait *= 2
			if wait > maxRetryBackoff {
				wait = maxRetryBackoff
			}
		}
		callCtx, cancel := context.WithTimeout(ctx, timeout)
		err := s.Send(callCtx, n)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if isPermanent(err) || ctx.Err() != nil {
			return err
		}
	}
	return lastErr
}

func formatEndpoint(ip string, port uint16) string {
	if ip == "" {
		return "-"
	}
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

func formatProto(transport, appProto string) string {
	switch {
	case transport != "" && appProto != "":
		return transport + "/" + appProto
	case appProto != "":
		return appProto
	case transport != "":
		return transport
	default:
		return "-"
	}
}

func notificationTime(n Notification) time.Time {
	ts := n.LastTsNs
	if ts == 0 {
		ts = n.Alert.TsNs
	}
	if ts == 0 {
		return time.Now().UTC()
	}
	return time.Unix(0, ts).UTC()
}

func httpStatusError(status int, body string) error {
	err := fmt.Errorf("http %d: %s", status, body)
	if status >= 400 && status < 500 && status != 429 && status != 408 {
		return permanentError{err: err}
	}
	return err
}
