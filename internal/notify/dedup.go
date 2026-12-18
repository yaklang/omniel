package notify

import (
	"math"
	"time"

	"github.com/yaklang/omniel/internal/detect"
)

// dedupKey groups identical alerts by signature and source/destination hosts.
// Ports are excluded so ephemeral client ports do not defeat deduplication.
type dedupKey struct {
	signatureID uint64
	signature   string
	srcIP       string
	dstIP       string
}

type dedupEntry struct {
	expiresAt time.Time
	count     int
	firstTsNs int64
	lastTsNs  int64
	lastAlert detect.Alert
}

// deduper emits the first alert of a key immediately (Count=1) and aggregates
// subsequent repeats within window into a single summary notification emitted
// when the window expires. It is owned by the single router goroutine.
type deduper struct {
	window     time.Duration
	maxEntries int
	entries    map[dedupKey]*dedupEntry
}

func newDeduper(window time.Duration, maxEntries int) *deduper {
	if maxEntries <= 0 {
		maxEntries = maxDedupEntries
	}
	return &deduper{
		window:     window,
		maxEntries: maxEntries,
		entries:    make(map[dedupKey]*dedupEntry),
	}
}

// add processes one alert at now. It returns zero, one, or two notifications
// to emit immediately (a flushed expired summary and/or the leading alert)
// and whether the alert was folded into an active window.
func (d *deduper) add(a detect.Alert, now time.Time) (emit []Notification, deduped bool) {
	if d.window <= 0 {
		return []Notification{singleNotification(a)}, false
	}
	key := dedupKey{
		signatureID: a.SignatureID,
		signature:   a.Signature,
		srcIP:       a.SrcIP,
		dstIP:       a.DstIP,
	}
	if cur, ok := d.entries[key]; ok {
		if now.Before(cur.expiresAt) {
			cur.count++
			if cur.count == 1 {
				cur.firstTsNs = a.TsNs
			}
			cur.lastTsNs = a.TsNs
			cur.lastAlert = a
			return nil, true
		}
		delete(d.entries, key)
		if cur.count > 0 {
			emit = append(emit, entryNotification(cur))
		}
	}
	if len(d.entries) >= d.maxEntries {
		emit = append(emit, d.flushExpired(now)...)
		if len(d.entries) >= d.maxEntries {
			if n, ok := d.evictOldest(); ok {
				emit = append(emit, n)
			}
		}
	}
	d.entries[key] = &dedupEntry{expiresAt: now.Add(d.window)}
	emit = append(emit, singleNotification(a))
	return emit, false
}

// flushExpired removes expired entries and returns summaries for any that
// accumulated repeats.
func (d *deduper) flushExpired(now time.Time) []Notification {
	if len(d.entries) == 0 {
		return nil
	}
	var out []Notification
	for k, e := range d.entries {
		if !now.Before(e.expiresAt) {
			delete(d.entries, k)
			if e.count > 0 {
				out = append(out, entryNotification(e))
			}
		}
	}
	return out
}

// flushAll drains every entry with accumulated repeats on shutdown.
func (d *deduper) flushAll() []Notification {
	if len(d.entries) == 0 {
		return nil
	}
	var out []Notification
	for k, e := range d.entries {
		delete(d.entries, k)
		if e.count > 0 {
			out = append(out, entryNotification(e))
		}
	}
	return out
}

func (d *deduper) evictOldest() (Notification, bool) {
	var (
		oldestKey dedupKey
		oldest    *dedupEntry
	)
	for k, e := range d.entries {
		if oldest == nil || e.expiresAt.Before(oldest.expiresAt) {
			oldestKey, oldest = k, e
		}
	}
	if oldest == nil {
		return Notification{}, false
	}
	delete(d.entries, oldestKey)
	if oldest.count > 0 {
		return entryNotification(oldest), true
	}
	return Notification{}, false
}

func singleNotification(a detect.Alert) Notification {
	return Notification{
		Alert:     a,
		Count:     1,
		FirstTsNs: a.TsNs,
		LastTsNs:  a.TsNs,
	}
}

func entryNotification(e *dedupEntry) Notification {
	return Notification{
		Alert:     e.lastAlert,
		Count:     e.count,
		FirstTsNs: e.firstTsNs,
		LastTsNs:  e.lastTsNs,
	}
}

// rateLimiter is a non-blocking token bucket owned by the router goroutine.
type rateLimiter struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newRateLimiter(rate float64, burst int, now time.Time) *rateLimiter {
	if rate <= 0 {
		return &rateLimiter{}
	}
	if burst <= 0 {
		burst = int(math.Ceil(rate))
		if burst < 1 {
			burst = 1
		}
	}
	return &rateLimiter{
		rate:   rate,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   now,
	}
}

func (l *rateLimiter) allow(now time.Time) bool {
	if l.rate <= 0 {
		return true
	}
	if dt := now.Sub(l.last).Seconds(); dt > 0 {
		l.tokens += dt * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
