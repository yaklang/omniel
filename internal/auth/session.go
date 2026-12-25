package auth

import (
	"encoding/base64"
	"sync"
	"time"
)

// sessions are kept in memory; a restart logs everyone out.
type sessions struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]session // keyed by the cookie value
}

type session struct {
	user    string
	expires time.Time
}

func newSessions(ttl time.Duration) *sessions {
	return &sessions{ttl: ttl, m: map[string]session{}}
}

func (s *sessions) create(user string, now time.Time) (string, time.Time) {
	id := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	exp := now.Add(s.ttl)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if now.After(v.expires) {
			delete(s.m, k)
		}
	}
	s.m[id] = session{user, exp}
	return id, exp
}

func (s *sessions) lookup(id string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[id]
	if ok && now.After(v.expires) {
		delete(s.m, id)
		ok = false
	}
	return v.user, ok
}

func (s *sessions) delete(id string) {
	s.mu.Lock()
	delete(s.m, id)
	s.mu.Unlock()
}

// dropUser ends every session of user except keep.
func (s *sessions) dropUser(user, keep string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if v.user == user && k != keep {
			delete(s.m, k)
		}
	}
}

// Login throttling: a username locks after userMaxFails consecutive
// failures, a client address after ipMaxFails, each for lockDuration.
// Counters reset after lockDuration without failures.
const (
	userMaxFails = 5
	ipMaxFails   = 20
	lockDuration = 15 * time.Minute
	limiterCap   = 10000 // most entries kept, except for attempts being checked
)

// limiter counts failures per key. Attempts being checked are counted too,
// so concurrent ones cannot exceed the limit.
type limiter struct {
	mu   sync.Mutex
	done *sync.Cond // an attempt finished
	m    map[string]*strikes
}

type strikes struct {
	fails   int
	pending int // attempts being checked
	last    time.Time
	until   time.Time
}

// attempt is one key a login counts against.
type attempt struct {
	key     string
	limit   int
	forgive bool // a success clears earlier failures
}

func newLimiter() *limiter {
	l := &limiter{m: map[string]*strikes{}}
	l.done = sync.NewCond(&l.mu)
	return l
}

// begin reserves one attempt on every key, to be ended with finish. If a
// key is locked it reserves nothing and returns that key and how long it
// stays locked. While the attempts being checked could still lock a key,
// begin waits for their outcome.
func (l *limiter) begin(attempts []attempt, now time.Time) (string, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		full := false
		for _, a := range attempts {
			s := l.m[a.key]
			if s == nil {
				continue
			}
			if now.Before(s.until) {
				return a.key, s.until.Sub(now)
			}
			full = full || s.pending > 0 && s.fails+s.pending >= a.limit
		}
		if !full {
			break
		}
		l.done.Wait()
	}
	for _, a := range attempts {
		l.entry(a.key, now).pending++
	}
	return "", 0
}

// entry returns the strikes of key, dropping failures older than
// lockDuration. Callers hold mu.
func (l *limiter) entry(key string, now time.Time) *strikes {
	s := l.m[key]
	if s == nil {
		if len(l.m) >= limiterCap {
			l.prune(now)
		}
		s = &strikes{}
		l.m[key] = s
	}
	if now.Sub(s.last) > lockDuration {
		s.fails = 0
	}
	return s
}

// prune drops the stale entries. If that does not get below limiterCap it
// also drops the entry with the oldest failure, a locked key only when every
// entry is locked. Refusal marks have no failure and go first. Callers hold mu.
func (l *limiter) prune(now time.Time) {
	var oldest string
	var first time.Time
	found := false
	for k, s := range l.m {
		if s.pending > 0 {
			continue
		}
		if now.Sub(s.last) > lockDuration && now.After(s.until) {
			delete(l.m, k)
			continue
		}
		age := s.last
		if now.Before(s.until) {
			age = age.Add(lockDuration) // after every key that is not locked
		}
		if !found || age.Before(first) {
			oldest, first, found = k, age, true
		}
	}
	if found && len(l.m) >= limiterCap {
		delete(l.m, oldest)
	}
}

// finish ends an attempt reserved by begin, counting it as a failure of
// every key if failed.
func (l *limiter) finish(attempts []attempt, failed bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range attempts {
		s := l.entry(a.key, now)
		s.pending--
		if failed {
			s.fails++
			s.last = now
			if s.fails >= a.limit {
				s.until = now.Add(lockDuration)
				s.fails = 0
			}
		} else if a.forgive {
			s.fails = 0
		}
		if s.pending == 0 && s.fails == 0 && !now.Before(s.until) {
			delete(l.m, a.key)
		}
	}
	l.done.Broadcast()
}

// firstRefusal reports whether a lock of key ending at until refuses ip for
// the first time, so that repeated attempts do not grow the audit log.
func (l *limiter) firstRefusal(key, ip string, until, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.entry("refused:"+ip+" "+key, now)
	if s.until.Equal(until) {
		return false
	}
	s.until = until
	return true
}
