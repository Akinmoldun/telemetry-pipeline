//go:build integration

package ingest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"telemetry-pipeline/server/internal/auth"
	"telemetry-pipeline/server/internal/signing"

	"github.com/google/uuid"
)

func signedReadRequest(target, deviceID, keyID string, priv []byte) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	ts := time.Now().UTC().Format(time.RFC3339)
	msg := []byte(req.URL.RequestURI() + "\n" + ts)
	req.Header.Set(auth.DeviceIDHeader, deviceID)
	req.Header.Set(auth.KeyIDHeader, keyID)
	req.Header.Set(auth.TimestampHeader, ts)
	req.Header.Set(auth.SignatureHeader, signing.Sign(priv, msg))
	return req
}

func decodeEventList(t *testing.T, body []byte) []json.RawMessage {
	t.Helper()
	var out struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode events response: %v body=%s", err, string(body))
	}
	return out.Events
}

func TestReadEventsSignedDeviceAuth(t *testing.T) {
	pool := setupPool(t)
	anchors := newAnchorStore(t)
	dev1, _, priv1 := newDevice(t, pool, "k1")
	dev2, _, priv2 := newDevice(t, pool, "k1")
	ingH := &Handler{Pool: pool, Anchors: anchors, MaxBatch: 500, MaxBodyBytes: 4 * 1024 * 1024, OperatorToken: "tok"}
	readH := &ReadHandler{Pool: pool, OperatorToken: "tok"}

	if code, _, body := postIngest(t, ingH, dev1, wireFor(t, dev1, testEvent{seq: 1, priv: priv1}, testEvent{seq: 2, priv: priv1})); code != http.StatusOK {
		t.Fatalf("ingest dev1 failed: %d %s", code, body)
	}
	if code, _, body := postIngest(t, ingH, dev2, wireFor(t, dev2, testEvent{seq: 1, priv: priv2})); code != http.StatusOK {
		t.Fatalf("ingest dev2 failed: %d %s", code, body)
	}

	// Device 1 requests events even while passing dev2's device_id query; it must only see its own events.
	req := signedReadRequest("/v1/events?device_id="+dev2, dev1, "k1", priv1)
	rr := httptest.NewRecorder()
	readH.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	events := decodeEventList(t, rr.Body.Bytes())
	if len(events) != 2 {
		t.Fatalf("expected 2 events for dev1, got %d", len(events))
	}
}

func TestReadEventsBadSignature(t *testing.T) {
	pool := setupPool(t)
	dev, _, priv := newDevice(t, pool, "k1")
	readH := &ReadHandler{Pool: pool, OperatorToken: "tok"}

	req := signedReadRequest("/v1/events?limit=10", dev, "k1", priv)
	req.Header.Set(auth.SignatureHeader, signing.Sign(priv, []byte("different-uri")))
	rr := httptest.NewRecorder()
	readH.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad signature, got %d", rr.Code)
	}
}

func TestReadEventsRevokedKey(t *testing.T) {
	pool := setupPool(t)
	dev, _, priv := newDevice(t, pool, "k1")
	if err := pool.RevokeKey(t.Context(), dev, "k1"); err != nil {
		t.Fatal(err)
	}
	readH := &ReadHandler{Pool: pool, OperatorToken: "tok"}

	req := signedReadRequest("/v1/events", dev, "k1", priv)
	rr := httptest.NewRecorder()
	readH.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked key, got %d", rr.Code)
	}
}

func TestReadEventsLimitAndAfter(t *testing.T) {
	pool := setupPool(t)
	anchors := newAnchorStore(t)
	dev, _, priv := newDevice(t, pool, "k1")
	ingH := &Handler{Pool: pool, Anchors: anchors, MaxBatch: 500, MaxBodyBytes: 4 * 1024 * 1024, OperatorToken: "tok"}
	readH := &ReadHandler{Pool: pool, OperatorToken: "tok"}

	if code, _, body := postIngest(t, ingH, dev, wireFor(t, dev,
		testEvent{seq: 1, priv: priv},
		testEvent{seq: 2, priv: priv},
		testEvent{seq: 3, priv: priv},
	)); code != http.StatusOK {
		t.Fatalf("ingest failed: %d %s", code, body)
	}

	req := signedReadRequest("/v1/events?limit=2", dev, "k1", priv)
	rr := httptest.NewRecorder()
	readH.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	events := decodeEventList(t, rr.Body.Bytes())
	if len(events) != 2 {
		t.Fatalf("expected 2 events with limit=2, got %d", len(events))
	}
	var second struct {
		ServerSeq int64 `json:"server_seq"`
	}
	if err := json.Unmarshal(events[1], &second); err != nil || second.ServerSeq <= 0 {
		t.Fatalf("expected positive server_seq in event, got %s (err=%v)", string(events[1]), err)
	}
	afterTarget := "/v1/events?after=" + strconv.FormatInt(second.ServerSeq, 10) + "&limit=2"
	reqAfter := signedReadRequest(afterTarget, dev, "k1", priv)
	rrAfter := httptest.NewRecorder()
	readH.ServeHTTP(rrAfter, reqAfter)
	if rrAfter.Code != http.StatusOK {
		t.Fatalf("expected 200 on after query, got %d body=%s", rrAfter.Code, rrAfter.Body.String())
	}
	afterEvents := decodeEventList(t, rrAfter.Body.Bytes())
	if len(afterEvents) != 1 {
		t.Fatalf("expected 1 event after seq %d, got %d", second.ServerSeq, len(afterEvents))
	}
}

func TestVerifyChainUnknownDeviceReturns404(t *testing.T) {
	pool := setupPool(t)
	anchors := newAnchorStore(t)
	adminH := &AdminHandler{Pool: pool, Anchors: anchors, OperatorToken: "tok"}

	req := httptest.NewRequest(http.MethodGet, "/v1/admin/verify-chain?device_id="+uuid.New().String(), nil)
	req.Header.Set("Authorization", "Bearer tok")
	rr := httptest.NewRecorder()
	adminH.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 unknown_device, got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestMigrateTracksSchemaMigrations(t *testing.T) {
	pool := setupPool(t)
	if err := pool.Migrate(t.Context()); err != nil {
		t.Fatalf("second Migrate failed: %v", err)
	}
	var count int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 recorded migrations, got %d", count)
	}
}
