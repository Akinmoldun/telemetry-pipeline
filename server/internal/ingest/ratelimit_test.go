package ingest

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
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
