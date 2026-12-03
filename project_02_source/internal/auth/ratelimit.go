package auth

import (
	"sync"
	"time"
)

// LoginRateLimiter tracks failed authentication attempts in a sliding time window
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

// Allow checks whether key is currently permitted to attempt login.
// If blocked, retryAfter indicates how long the caller must wait.
func (l *LoginRateLimiter) Allow(key string) (bool, time.Duration) {
	if key == "" {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	kept := l.pruneLocked(key, now)
	if len(kept) < l.maxAttempts {
		return true, 0
	}
	retryAfter := kept[0].Add(l.window).Sub(now)
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

// RecordFailure records a failed login attempt for key.
func (l *LoginRateLimiter) RecordFailure(key string) {
	if key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if l.lastSweep.IsZero() || now.Sub(l.lastSweep) >= l.window {
		for k := range l.attempts {
			l.pruneLocked(k, now)
		}
		l.lastSweep = now
	}
	kept := l.pruneLocked(key, now)
	l.attempts[key] = append(kept, now)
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

