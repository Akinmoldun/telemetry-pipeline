package ingest

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter enforces a per-device token bucket using only the Go standard library.
type RateLimiter struct {
	mu           sync.Mutex
	rate         float64
	burst        float64
	maxPeekBytes int64
	now          func() time.Time
	buckets      map[string]*tokenBucket
}

// NewRateLimiter creates a limiter allowing rps sustained requests per key with the given burst size.
func NewRateLimiter(rps float64, burst int) *RateLimiter {
	if rps <= 0 {
		rps = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &RateLimiter{
		rate:         rps,
		burst:        float64(burst),
		maxPeekBytes: 4 * 1024 * 1024,
		now:          time.Now,
		buckets:      make(map[string]*tokenBucket),
	}
}

// Allow reports whether a request for key may proceed. When denied, retryAfter is the wait time.
func (rl *RateLimiter) Allow(key string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.now()
	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) > 10000 {
			for k, existing := range rl.buckets {
				if now.Sub(existing.last) > 10*time.Minute {
					delete(rl.buckets, k)
				}
			}
		}
		b = &tokenBucket{tokens: rl.burst, last: now}
		rl.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rl.rate
		if b.tokens > rl.burst {
			b.tokens = rl.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens -= 1
		return true, 0
	}
	wait := time.Duration(math.Ceil(((1 - b.tokens) / rl.rate) * float64(time.Second)))
	if wait < time.Second {
		wait = time.Second
	}
	return false, wait
}

type restoreReadCloser struct {
	io.Reader
	io.Closer
}

// Middleware rate limits POST /v1/ingest requests by device_id (falling back to client IP).
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := clientIP(r)
		if r.Body != nil {
			limit := rl.maxPeekBytes
			if limit <= 0 {
				limit = 4 * 1024 * 1024
			}
			origBody := r.Body
			peek, err := io.ReadAll(io.LimitReader(origBody, limit))
			r.Body = restoreReadCloser{
				Reader: io.MultiReader(bytes.NewReader(peek), origBody),
				Closer: origBody,
			}
			if err == nil && len(peek) > 0 {
				var partial struct {
					DeviceID string `json:"device_id"`
				}
				if json.Unmarshal(peek, &partial) == nil && partial.DeviceID != "" {
					key = "device:" + partial.DeviceID
				}
			}
		}
		allowed, retryAfter := rl.Allow(key)
		if !allowed {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			http.Error(w, "rate_limited", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return "ip:" + host
	}
	if r.RemoteAddr != "" {
		return "ip:" + r.RemoteAddr
	}
	return "ip:unknown"
}
