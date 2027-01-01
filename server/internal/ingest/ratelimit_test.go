package ingest

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRateLimiterAllowsBurstAndThrottles(t *testing.T) {
	rl := NewRateLimiter(1, 2)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	if ok, _ := rl.Allow("device:a"); !ok {
		t.Fatal("first request should be allowed")
	}
	if ok, _ := rl.Allow("device:a"); !ok {
		t.Fatal("second request in burst should be allowed")
	}
	ok, retryAfter := rl.Allow("device:a")
	if ok {
		t.Fatal("third request should be throttled")
	}
	if retryAfter < time.Second {
		t.Fatalf("expected retryAfter >= 1s, got %v", retryAfter)
	}
}

func TestRateLimiterIsolatesDevices(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	if ok, _ := rl.Allow("device:a"); !ok {
		t.Fatal("device:a first request should be allowed")
	}
	if ok, _ := rl.Allow("device:a"); ok {
		t.Fatal("device:a second request should be throttled")
	}
	if ok, _ := rl.Allow("device:b"); !ok {
		t.Fatal("device:b should have its own bucket")
	}
}

func TestRateLimiterRefillsOverTime(t *testing.T) {
	rl := NewRateLimiter(2, 1)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	if ok, _ := rl.Allow("device:a"); !ok {
		t.Fatal("first request should be allowed")
	}
	if ok, _ := rl.Allow("device:a"); ok {
		t.Fatal("second immediate request should be throttled")
	}
	now = now.Add(600 * time.Millisecond)
	if ok, _ := rl.Allow("device:a"); !ok {
		t.Fatal("request after refill interval should be allowed")
	}
}

func TestRateLimiterMiddlewareReturns429WithRetryAfter(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	body := []byte(`{"device_id":"dev-1","events":[]}`)
	req1 := httptest.NewRequest(http.MethodPost, "/v1/ingest", bytes.NewReader(body))
	rr1 := httptest.NewRecorder()
	handler.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/ingest", bytes.NewReader(body))
	rr2 := httptest.NewRecorder()
	handler.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rr2.Code)
	}
	ra := rr2.Header().Get("Retry-After")
	secs, err := strconv.Atoi(ra)
	if err != nil || secs < 1 {
		t.Fatalf("expected positive Retry-After seconds, got %q (err=%v)", ra, err)
	}
}

func TestRateLimiterMiddlewarePreservesBody(t *testing.T) {
	rl := NewRateLimiter(10, 10)
	want := []byte(`{"device_id":"dev-1","events":[{"k":"v"}]}`)
	var got []byte
	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		got, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/ingest", bytes.NewReader(want))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("body modified: got %q want %q", got, want)
	}
}

func TestRateLimiterMiddlewareBlocksRandomDeviceIDBypass(t *testing.T) {
	rl := NewRateLimiter(1, 2)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 3; i++ {
		body := []byte(fmt.Sprintf(`{"device_id":"random-dev-%d","events":[]}`, i))
		req := httptest.NewRequest(http.MethodPost, "/v1/ingest", bytes.NewReader(body))
		req.RemoteAddr = "203.0.113.10:5555"
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if i < 2 && rr.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i, rr.Code)
		}
		if i == 2 {
			if rr.Code != http.StatusTooManyRequests {
				t.Fatalf("expected 429 when cycling random device_ids from same IP, got %d", rr.Code)
			}
			secs, err := strconv.Atoi(rr.Header().Get("Retry-After"))
			if err != nil || secs < 1 {
				t.Fatalf("expected positive Retry-After, got %q (err=%v)", rr.Header().Get("Retry-After"), err)
			}
		}
	}
}

type trackingBody struct {
	r     io.Reader
	reads int
}

func (tb *trackingBody) Read(p []byte) (int, error) {
	tb.reads++
	return tb.r.Read(p)
}

func (tb *trackingBody) Close() error { return nil }

func TestRateLimiterMiddlewareRejectsBeforeReadingBody(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Exhaust the IP bucket first.
	req1 := httptest.NewRequest(http.MethodPost, "/v1/ingest", bytes.NewReader([]byte(`{"device_id":"dev-1","events":[]}`)))
	req1.RemoteAddr = "203.0.113.20:4000"
	rr1 := httptest.NewRecorder()
	handler.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr1.Code)
	}

	tb := &trackingBody{r: bytes.NewReader([]byte(`{"device_id":"dev-2","events":[]}`))}
	req2 := httptest.NewRequest(http.MethodPost, "/v1/ingest", tb)
	req2.RemoteAddr = "203.0.113.20:4001"
	rr2 := httptest.NewRecorder()
	handler.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rr2.Code)
	}
	if tb.reads != 0 {
		t.Fatalf("expected request body not to be read when IP-limited, got %d reads", tb.reads)
	}
}

func TestRateLimiterMiddlewareSharedDeviceAcrossIPs(t *testing.T) {
	rl := NewRateLimiter(1, 2)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/ingest", bytes.NewReader([]byte(`{"device_id":"shared-dev","events":[]}`)))
		req.RemoteAddr = fmt.Sprintf("203.0.113.%d:5000", i+1)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if i < 2 && rr.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i, rr.Code)
		}
		if i == 2 && rr.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 when same device_id exceeds burst across IPs, got %d", rr.Code)
		}
	}
}

func TestRateLimiterMiddlewareLargeBodyPeekExtractsDeviceID(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	pad := strings.Repeat("a", 80*1024) // larger than defaultMaxPeekBytes (64 KiB)
	want := []byte(fmt.Sprintf(`{"device_id":"big-dev","events":[{"pad":"%s"}]}`, pad))
	var got []byte
	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		got, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/ingest", bytes.NewReader(want))
	req.RemoteAddr = "203.0.113.30:6000"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("large body corrupted: got %d bytes want %d bytes", len(got), len(want))
	}
	if ok, _ := rl.Allow("device:big-dev"); ok {
		t.Fatal("expected device:big-dev bucket to have been consumed despite >64 KiB body")
	}
}

func TestRateLimiterPrunesIdleBucketsAndCapsSize(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	rl.idleTTL = 5 * time.Minute
	rl.pruneInterval = time.Minute
	now := time.Unix(1000, 0)
	rl.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if ok, _ := rl.Allow(fmt.Sprintf("device:old-%d", i)); !ok {
			t.Fatalf("expected old-%d to be allowed", i)
		}
	}
	rl.mu.Lock()
	if len(rl.buckets) != 3 {
		rl.mu.Unlock()
		t.Fatalf("expected 3 buckets, got %d", len(rl.buckets))
	}
	rl.mu.Unlock()

	// Advance past idleTTL and pruneInterval; old buckets should be removed.
	now = now.Add(6 * time.Minute)
	if ok, _ := rl.Allow("device:fresh"); !ok {
		t.Fatal("expected fresh device to be allowed")
	}
	rl.mu.Lock()
	if len(rl.buckets) != 1 {
		n := len(rl.buckets)
		rl.mu.Unlock()
		t.Fatalf("expected idle buckets to be pruned leaving 1, got %d", n)
	}
	_, hasFresh := rl.buckets["device:fresh"]
	rl.mu.Unlock()
	if !hasFresh {
		t.Fatal("expected device:fresh to remain in bucket map")
	}

	// Hard cap: even when all keys are active within idleTTL, bucket count stays <= maxBuckets.
	rl.maxBuckets = 5
	for i := 0; i < 20; i++ {
		now = now.Add(time.Millisecond)
		rl.Allow(fmt.Sprintf("device:flood-%d", i))
	}
	rl.mu.Lock()
	gotLen := len(rl.buckets)
	rl.mu.Unlock()
	if gotLen > 5 {
		t.Fatalf("expected bucket map capped at 5, got %d", gotLen)
	}
}
