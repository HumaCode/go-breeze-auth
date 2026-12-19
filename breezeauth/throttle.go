package breezeauth

import (
	"strings"
	"sync"
	"time"
)

// loginThrottle tracks failed logins per (identifier, client IP) in memory.
// It applies to unknown identifiers too, so responses never reveal whether an
// account exists, and one client cannot lock an account out for everyone else.
type loginThrottle struct {
	mu      sync.Mutex
	entries map[string]*throttleEntry
	ops     int
}

type throttleEntry struct {
	ident       string
	fails       int
	lastFail    time.Time
	lockedUntil time.Time
}

func newLoginThrottle() *loginThrottle {
	return &loginThrottle{entries: make(map[string]*throttleEntry)}
}

func throttleKey(ident, ip string) string { return ident + "\x00" + ip }

// blocked reports whether (ident, ip) is currently locked.
func (t *loginThrottle) blocked(ident, ip string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[throttleKey(ident, ip)]
	return e != nil && now.Before(e.lockedUntil)
}

// fail records a failure. Returns true when this failure triggers the lock.
// Failures older than window are forgotten.
func (t *loginThrottle) fail(ident, ip string, now time.Time, max int, window time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.ops++
	if t.ops%256 == 0 {
		t.sweep(now, window)
	}

	k := throttleKey(ident, ip)
	e := t.entries[k]
	if e == nil {
		e = &throttleEntry{ident: ident}
		t.entries[k] = e
	}
	if now.Sub(e.lastFail) > window {
		e.fails = 0
	}
	e.fails++
	e.lastFail = now
	if e.fails >= max {
		e.fails = 0
		e.lockedUntil = now.Add(window)
		return true
	}
	return false
}

func (t *loginThrottle) reset(ident, ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, throttleKey(ident, ip))
}

// clear removes every entry for the given identifiers (any IP).
func (t *loginThrottle) clear(idents ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, e := range t.entries {
		for _, id := range idents {
			if e.ident == id {
				delete(t.entries, k)
				break
			}
		}
	}
}

// lockedUntil returns the latest active lock across idents and IPs.
func (t *loginThrottle) lockedUntil(now time.Time, idents ...string) (time.Time, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var latest time.Time
	for _, e := range t.entries {
		if !now.Before(e.lockedUntil) {
			continue
		}
		for _, id := range idents {
			if e.ident == id && e.lockedUntil.After(latest) {
				latest = e.lockedUntil
			}
		}
	}
	return latest, !latest.IsZero()
}

func (t *loginThrottle) sweep(now time.Time, window time.Duration) {
	for k, e := range t.entries {
		if now.After(e.lockedUntil) && now.Sub(e.lastFail) > window {
			delete(t.entries, k)
		}
	}
}

func normalizeIdent(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
