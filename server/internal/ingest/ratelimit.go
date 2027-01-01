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

const (
	defaultMaxPeekBytes  = 64 * 1024 // 64 KiB cap before extracting device_id
	defaultIdleTTL       = 10 * time.Minute
	defaultPruneInterval = time.Minute
	defaultMaxBuckets    = 10000
)

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter enforces per-IP and per-device token buckets using only the Go standard library.
type RateLimiter struct {
	mu            sync.Mutex
	rate          float64
	burst         float64
	maxPeekBytes  int64
	idleTTL       time.Duration
	pruneInterval time.Duration
	maxBuckets    int
	lastPrune     time.Time
	now           func() time.Time
	buckets       map[string]*tokenBucket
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
		rate:          rps,
		burst:         float64(burst),
		maxPeekBytes:  defaultMaxPeekBytes,
		idleTTL:       defaultIdleTTL,
		pruneInterval: defaultPruneInterval,
		maxBuckets:    defaultMaxBuckets,
		now:           time.Now,
		buckets:       make(map[string]*tokenBucket),
	}
}

// Allow reports whether a request for key may proceed. When denied, retryAfter is the wait time.
func (rl *RateLimiter) Allow(key string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.now()
	if rl.pruneInterval > 0 && (rl.lastPrune.IsZero() || now.Sub(rl.lastPrune) >= rl.pruneInterval) {
		rl.pruneLocked(now)
	}
	b, ok := rl.buckets[key]
	if !ok {
		if rl.maxBuckets > 0 && len(rl.buckets) >= rl.maxBuckets {
			rl.pruneLocked(now)
			if len(rl.buckets) >= rl.maxBuckets {
				rl.evictOldestLocked()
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

func (rl *RateLimiter) pruneLocked(now time.Time) {
	rl.lastPrune = now
	if rl.idleTTL <= 0 {
		return
	}
	for k, b := range rl.buckets {
		if now.Sub(b.last) > rl.idleTTL {
			delete(rl.buckets, k)
		}
	}
}

func (rl *RateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range rl.buckets {
		if first || b.last.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.last
			first = false
		}
	}
	if !first {
		delete(rl.buckets, oldestKey)
	}
}

type restoreReadCloser struct {
	io.Reader
	io.Closer
}

// Middleware checks the client IP bucket before reading the request body, peeks at most
// maxPeekBytes (default 64 KiB) to extract device_id, and then also checks the device_id bucket.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allowed, retryAfter := rl.Allow(clientIP(r)); !allowed {
			writeRateLimited(w, retryAfter)
			return
		}
		if r.Body != nil {
			limit := rl.maxPeekBytes
			if limit <= 0 {
				limit = defaultMaxPeekBytes
			}
			origBody := r.Body
			peek, err := io.ReadAll(io.LimitReader(origBody, limit))
			r.Body = restoreReadCloser{
				Reader: io.MultiReader(bytes.NewReader(peek), origBody),
				Closer: origBody,
			}
			if err == nil && len(peek) > 0 {
				if deviceID := extractDeviceID(peek); deviceID != "" {
					if allowed, retryAfter := rl.Allow("device:" + deviceID); !allowed {
						writeRateLimited(w, retryAfter)
						return
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeRateLimited(w http.ResponseWriter, retryAfter time.Duration) {
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	http.Error(w, "rate_limited", http.StatusTooManyRequests)
}

// extractDeviceID streams top-level JSON tokens from peek so device_id can be found
// even when a large request body is truncated after maxPeekBytes.
func extractDeviceID(peek []byte) string {
	dec := json.NewDecoder(bytes.NewReader(peek))
	tok, err := dec.Token()
	if err != nil {
		return ""
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return ""
	}
	depth := 1
	for depth > 0 {
		t, err := dec.Token()
		if err != nil {
			return ""
		}
		if depth == 1 {
			if d, ok := t.(json.Delim); ok {
				if d == '}' {
					return ""
				}
				return ""
			}
			key, ok := t.(string)
			if !ok {
				return ""
			}
			vt, err := dec.Token()
			if err != nil {
				return ""
			}
			if key == "device_id" {
				if s, ok := vt.(string); ok {
					return s
				}
			}
			if d, ok := vt.(json.Delim); ok {
				if d == '{' || d == '[' {
					depth++
				} else {
					return ""
				}
			}
			continue
		}
		if d, ok := t.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else if d == '}' || d == ']' {
				depth--
			}
		}
	}
	return ""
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
