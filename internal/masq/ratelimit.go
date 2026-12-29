package masq

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultHandshakeRate  = 5.0 // handshakes/sec per source IP
	defaultHandshakeBurst = 10
	maxLimiterEntries     = 4096
	limiterSweepInterval  = 10 * time.Second
	limiterEntryTTL       = time.Minute
)

// RateLimitConfig configures per-source-IP QUIC Retry validation rate limiting.
type RateLimitConfig struct {
	Rate  float64
	Burst int
}

type ipLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// handshakeLimiter decides when incoming QUIC handshakes require Retry source
// address validation using a bounded per-source-IP map of x/time/rate limiters.
type handshakeLimiter struct {
	mu        sync.Mutex
	entries   map[netip.Addr]*ipLimiter
	limit     rate.Limit
	burst     int
	lastSweep time.Time
}

func newHandshakeLimiter(cfg RateLimitConfig) *handshakeLimiter {
	r := cfg.Rate
	if r <= 0 {
		r = defaultHandshakeRate
	}
	b := cfg.Burst
	if b <= 0 {
		b = defaultHandshakeBurst
	}
	return &handshakeLimiter{
		entries:   make(map[netip.Addr]*ipLimiter),
		limit:     rate.Limit(r),
		burst:     b,
		lastSweep: time.Now(),
	}
}

// RequireValidation reports whether addr must complete QUIC Retry validation.
func (l *handshakeLimiter) RequireValidation(addr net.Addr) bool {
	ip := extractIP(addr)
	if !ip.IsValid() {
		return true
	}

	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.sweepLocked(now)

	entry, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= maxLimiterEntries {
			return true
		}
		entry = &ipLimiter{
			limiter:  rate.NewLimiter(l.limit, l.burst),
			lastSeen: now,
		}
		l.entries[ip] = entry
	}
	entry.lastSeen = now
	return !entry.limiter.AllowN(now, 1)
}

func (l *handshakeLimiter) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < limiterSweepInterval {
		return
	}
	l.lastSweep = now
	for ip, entry := range l.entries {
		if now.Sub(entry.lastSeen) > limiterEntryTTL {
			delete(l.entries, ip)
		}
	}
}

func extractIP(addr net.Addr) netip.Addr {
	switch a := addr.(type) {
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}
