package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"telemetry-pipeline/agent/internal/envelope"
	"telemetry-pipeline/agent/internal/outbox"
	"telemetry-pipeline/agent/internal/signing"

	"github.com/google/uuid"
)

func newTestAgent(t *testing.T) (*outbox.Outbox, string, []byte) {
	t.Helper()
	o, err := outbox.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close() })
	deviceID := uuid.New().String()
	if err := o.SetDeviceID(deviceID); err != nil {
		t.Fatal(err)
	}
	if err := o.SetMeta("key_id", "default"); err != nil {
		t.Fatal(err)
	}
	_, priv, err := genKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := o.SetMeta("private_key", string(priv)); err != nil {
		t.Fatal(err)
	}
	return o, deviceID, priv
}

func recordTestEvents(t *testing.T, o *outbox.Outbox, deviceID string, priv []byte, n int) []string {
	t.Helper()
	last, err := o.GetLastSeq()
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		seq := last + int64(i) + 1
		eventID := uuid.New().String()
		env := envelope.Envelope{
			Version:    1,
			EventID:    eventID,
			DeviceID:   deviceID,
			KeyID:      "default",
			Seq:        seq,
			RecordedAt: time.Now().UTC().Format(time.RFC3339),
			Type:       "gps.fix",
			Payload:    []byte(`{"lat":1.0}`),
		}
		cb, err := env.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		sig := signing.Sign(priv, cb)
		if _, _, err := o.Record(deviceID, cb, sig); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, eventID)
	}
	return ids
}

func decodeEventsForServer(r *http.Request) []json.RawMessage {
	var req struct {
		Events []json.RawMessage `json:"events"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	return req.Events
}

func TestSyncKeepsPendingOnRequestLevelErrors(t *testing.T) {
	for _, status := range []int{
		http.StatusUnauthorized,
		http.StatusNotFound,
		http.StatusTooManyRequests,
		http.StatusBadRequest,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			o, deviceID, priv := newTestAgent(t)
			recordTestEvents(t, o, deviceID, priv, 2)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "request rejected", status)
			}))
			defer srv.Close()

			if err := runSync(o, deviceID, srv.URL, 100); err == nil {
				t.Fatalf("expected sync error for %d", status)
			}
			pending, _ := o.CountPending()
			failed, _ := o.CountFailed()
			if pending != 2 || failed != 0 {
				t.Fatalf("expected 2 pending and 0 failed, got pending=%d failed=%d", pending, failed)
			}
		})
	}
}

func TestSyncSplitsBatchOn413(t *testing.T) {
	o, deviceID, priv := newTestAgent(t)
	recordTestEvents(t, o, deviceID, priv, 4)
	var mu sync.Mutex
	var sizes []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events := decodeEventsForServer(r)
		mu.Lock()
		sizes = append(sizes, len(events))
		mu.Unlock()
		if len(events) > 2 {
			http.Error(w, "too_large", http.StatusRequestEntityTooLarge)
			return
		}
		results := make([]map[string]any, len(events))
		for i := range events {
			results[i] = map[string]any{"index": i, "status": "accepted"}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer srv.Close()

	if err := runSync(o, deviceID, srv.URL, 100); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	pending, _ := o.CountPending()
	if pending != 0 {
		t.Fatalf("expected 0 pending, got %d", pending)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sizes) != 3 || sizes[0] != 4 || sizes[1] != 2 || sizes[2] != 2 {
		t.Fatalf("expected batch sizes [4 2 2], got %v", sizes)
	}
}

func TestSyncMarksOnlyRejectedEventsFailedAndRequeue(t *testing.T) {
	o, deviceID, priv := newTestAgent(t)
	ids := recordTestEvents(t, o, deviceID, priv, 2)
	var acceptAllCalls atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events := decodeEventsForServer(r)
		results := make([]map[string]any, len(events))
		if acceptAllCalls.Load() {
			for i := range events {
				results[i] = map[string]any{"index": i, "status": "accepted"}
			}
		} else {
			results[0] = map[string]any{"index": 0, "status": "rejected", "reason": "bad_signature"}
			results[1] = map[string]any{"index": 1, "status": "accepted"}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer srv.Close()

	if err := runSync(o, deviceID, srv.URL, 100); err == nil {
		t.Fatal("expected error because one event was permanently rejected")
	}
	pending, _ := o.CountPending()
	failed, _ := o.CountFailed()
	if pending != 0 || failed != 1 {
		t.Fatalf("expected pending=0 failed=1, got pending=%d failed=%d", pending, failed)
	}
	failedRows, err := o.ListFailed(10)
	if err != nil || len(failedRows) != 1 || failedRows[0].EventID != ids[0] {
		t.Fatalf("expected failed event %s, got %+v err=%v", ids[0], failedRows, err)
	}

	requeued, err := o.RequeueFailed()
	if err != nil || requeued != 1 {
		t.Fatalf("expected 1 requeued, got %d err=%v", requeued, err)
	}
	pending, _ = o.CountPending()
	failed, _ = o.CountFailed()
	if pending != 1 || failed != 0 {
		t.Fatalf("expected pending=1 failed=0 after requeue, got pending=%d failed=%d", pending, failed)
	}

	acceptAllCalls.Store(true)
	if err := runSync(o, deviceID, srv.URL, 100); err != nil {
		t.Fatalf("resync after requeue failed: %v", err)
	}
	pending, _ = o.CountPending()
	failed, _ = o.CountFailed()
	if pending != 0 || failed != 0 {
		t.Fatalf("expected empty outbox, got pending=%d failed=%d", pending, failed)
	}
}

func TestSyncRetriesDBInsertFailed(t *testing.T) {
	o, deviceID, priv := newTestAgent(t)
	recordTestEvents(t, o, deviceID, priv, 1)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events := decodeEventsForServer(r)
		n := calls.Add(1)
		results := make([]map[string]any, len(events))
		if n == 1 {
			results[0] = map[string]any{"index": 0, "status": "rejected", "reason": "db_insert_failed"}
		} else {
			results[0] = map[string]any{"index": 0, "status": "accepted"}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer srv.Close()

	if err := runSync(o, deviceID, srv.URL, 100); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	if calls.Load() < 2 {
		t.Fatalf("expected retry after db_insert_failed, calls=%d", calls.Load())
	}
	pending, _ := o.CountPending()
	failed, _ := o.CountFailed()
	if pending != 0 || failed != 0 {
		t.Fatalf("expected pending=0 failed=0, got pending=%d failed=%d", pending, failed)
	}
}
