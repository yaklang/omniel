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
	limiterCap   = 10000 // entries before stale ones are pruned
)

type limiter struct {
	mu sync.Mutex
	m  map[string]*strikes
}

type strikes struct {
	fails int
	last  time.Time
	until time.Time
}

func newLimiter() *limiter { return &limiter{m: map[string]*strikes{}} }

// locked reports how long key stays locked.
func (l *limiter) locked(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s, ok := l.m[key]; ok && now.Before(s.until) {
		return s.until.Sub(now)
	}
	return 0
}

func (l *limiter) fail(key string, limit int, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) >= limiterCap {
		for k, s := range l.m {
			if now.Sub(s.last) > lockDuration && now.After(s.until) {
				delete(l.m, k)
			}
		}
	}
	s := l.m[key]
	if s == nil || now.Sub(s.last) > lockDuration {
		s = &strikes{}
		l.m[key] = s
	}
	s.fails++
	s.last = now
	if s.fails >= limit {
		s.until = now.Add(lockDuration)
		s.fails = 0
	}
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}
