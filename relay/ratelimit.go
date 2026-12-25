package relay

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// IPRateLimiter enforces a rolling-window request cap per source IP.
type IPRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string][]time.Time
	ops     uint64
	nowFunc func() time.Time
}

// NewIPRateLimiter creates a limiter allowing limit requests per window per IP.
func NewIPRateLimiter(limit int, window time.Duration) *IPRateLimiter {
	return &IPRateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string][]time.Time),
		nowFunc: time.Now,
	}
}

// Allow records a request from ip and returns true if within quota.
func (l *IPRateLimiter) Allow(ip string) bool {
	now := l.nowFunc()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.ops++
	if l.ops%256 == 0 {
		l.pruneLocked(cutoff)
	}

	ts := l.entries[ip]
	keep := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= l.limit {
		l.entries[ip] = keep
		return false
	}
	keep = append(keep, now)
	l.entries[ip] = keep
	return true
}

func (l *IPRateLimiter) pruneLocked(cutoff time.Time) {
	for ip, ts := range l.entries {
		keep := ts[:0]
		for _, t := range ts {
			if t.After(cutoff) {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(l.entries, ip)
		} else {
			l.entries[ip] = keep
		}
	}
}

// ClientIP extracts the real client IP, honoring X-Real-IP / X-Forwarded-For when proxied via loopback.
func ClientIP(r *http.Request) string {
	return ClientIPWithPolicy(r, DefaultTrustProxyHeaders)
}

// ClientIPWithPolicy extracts the client IP honoring forwarded headers according to trustPolicy
// ("loopback", "private", "all", or "none").
func ClientIPWithPolicy(r *http.Request, trustPolicy string) string {
	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = host
	}

	parsed := net.ParseIP(remoteHost)
	trust := false
	switch trustPolicy {
	case "all":
		trust = true
	case "private":
		trust = parsed != nil && (parsed.IsLoopback() || parsed.IsPrivate())
	case "none":
		trust = false
	default: // "loopback"
		trust = parsed != nil && parsed.IsLoopback()
	}

	if trust {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
	}
	return remoteHost
}

// ByteLimiter implements a smooth GCRA token bucket for per-direction bandwidth limiting.
type ByteLimiter struct {
	rateBytesPerSec float64
	burstDuration   time.Duration
	nextAllowed     time.Time
}

// NewByteLimiter creates a per-direction byte rate limiter.
func NewByteLimiter(rateBytesPerSec int64) *ByteLimiter {
	return &ByteLimiter{
		rateBytesPerSec: float64(rateBytesPerSec),
		burstDuration:   500 * time.Millisecond,
	}
}

// Wait blocks until n bytes are permitted under the configured rate, or returns ctx.Err().
func (b *ByteLimiter) Wait(ctx context.Context, n int) error {
	if b == nil || b.rateBytesPerSec <= 0 || n <= 0 {
		return nil
	}
	now := time.Now()
	minTime := now.Add(-b.burstDuration)
	if b.nextAllowed.IsZero() || b.nextAllowed.Before(minTime) {
		b.nextAllowed = minTime
	}

	cost := time.Duration(float64(n) / b.rateBytesPerSec * float64(time.Second))
	wait := b.nextAllowed.Sub(now)
	b.nextAllowed = b.nextAllowed.Add(cost)

	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
