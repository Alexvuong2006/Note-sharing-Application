package auth

import (
	"sync"
	"time"
)

// LoginRateLimiter tracks authentication attempts in a sliding time window
// to protect against brute-force password guessing.
type LoginRateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	attempts    map[string][]time.Time
	lastSweep   time.Time
	now         func() time.Time
}

// NewLoginRateLimiter creates a rate limiter allowing at most maxAttempts failed logins
// per key within window.
func NewLoginRateLimiter(maxAttempts int, window time.Duration) *LoginRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if window <= 0 {
		window = time.Minute
	}
	return &LoginRateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		attempts:    make(map[string][]time.Time),
		now:         func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the clock for deterministic tests.
func (l *LoginRateLimiter) SetClock(fn func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if fn != nil {
		l.now = fn
	}
}

// Reserve atomically checks every key and, if all are under the limit, counts one attempt
// against each of them. Counting before the (slow) credential check means parallel requests
// cannot all slip through the same free slot. Empty keys are ignored.
//
// A failed attempt simply keeps its slot; call release when the attempt must not count
// (successful login or internal error). If blocked, release is nil and retryAfter indicates
// how long the caller must wait.
func (l *LoginRateLimiter) Reserve(keys ...string) (release func(), retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweepLocked(now)

	for _, key := range keys {
		if key == "" {
			continue
		}
		kept := l.pruneLocked(key, now)
		if len(kept) < l.maxAttempts {
			continue
		}
		wait := kept[0].Add(l.window).Sub(now)
		if wait < time.Second {
			wait = time.Second
		}
		if wait > retryAfter {
			retryAfter = wait
		}
	}
	if retryAfter > 0 {
		return nil, retryAfter
	}

	for _, key := range keys {
		if key != "" {
			l.attempts[key] = append(l.attempts[key], now)
		}
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, key := range keys {
				l.removeOneLocked(key, now)
			}
		})
	}, 0
}

func (l *LoginRateLimiter) removeOneLocked(key string, at time.Time) {
	ts := l.attempts[key]
	for i, t := range ts {
		if t.Equal(at) {
			ts = append(ts[:i], ts[i+1:]...)
			break
		}
	}
	if len(ts) == 0 {
		delete(l.attempts, key)
		return
	}
	l.attempts[key] = ts
}

func (l *LoginRateLimiter) sweepLocked(now time.Time) {
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < l.window {
		return
	}
	for k := range l.attempts {
		l.pruneLocked(k, now)
	}
	l.lastSweep = now
}

// Reset clears recorded failed attempts for key (e.g., after successful authentication).
func (l *LoginRateLimiter) Reset(key string) {
	if key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

func (l *LoginRateLimiter) pruneLocked(key string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	ts := l.attempts[key]
	if len(ts) == 0 {
		return nil
	}
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
		return nil
	}
	l.attempts[key] = kept
	return kept
}
