//go:build integration

package ingest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"telemetry-pipeline/server/internal/anchor"
	"telemetry-pipeline/server/internal/db"
	"telemetry-pipeline/server/internal/envelope"
	"telemetry-pipeline/server/internal/signing"

	"github.com/google/uuid"
)

func setupPool(t *testing.T) *db.Pool {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://postgres@localhost:5432/telemetry?sslmode=disable"
	}
	pool, err := db.NewPool(t.Context(), dsn)
	if err != nil {
		t.Skip("no db:", err)
	}
	if err := pool.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func newAnchorStore(t *testing.T) *anchor.Store {
	t.Helper()
	dir := t.TempDir()
	store, err := anchor.Open(dir+"/anchor.key", dir+"/anchors.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func newDevice(t *testing.T, pool *db.Pool, keyID string) (string, []byte, []byte) {
	t.Helper()
	deviceID := uuid.New().String()
	pub, priv, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.CreateDevice(t.Context(), deviceID); err != nil {
		t.Fatal(err)
	}
	if err := pool.AddKey(t.Context(), deviceID, keyID, pub, "active"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO device_seq(device_id,last_seq) VALUES($1,0) ON CONFLICT DO NOTHING`, deviceID); err != nil {
		t.Fatal(err)
	}
	return deviceID, pub, priv
}

type testEvent struct {
	eventID    string
	seq        int64
	recordedAt string
	payload    string
	deviceID   string
	keyID      string
	priv       []byte
}

func makeEvent(t *testing.T, ev testEvent) (envelope.Envelope, []byte, string) {
	t.Helper()
	if ev.recordedAt == "" {
		ev.recordedAt = "2026-12-31T10:00:00Z"
	}
	if ev.payload == "" {
		ev.payload = `{"lat":1.0}`
	}
	if ev.keyID == "" {
		ev.keyID = "k1"
	}
	if ev.eventID == "" {
		ev.eventID = uuid.New().String()
	}
	e := envelope.Envelope{
		Version:    1,
		EventID:    ev.eventID,
		DeviceID:   ev.deviceID,
		KeyID:      ev.keyID,
		Seq:        ev.seq,
		RecordedAt: ev.recordedAt,
		Type:       "gps.fix",
		Payload:    json.RawMessage(ev.payload),
	}
	cb, err := e.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	sig := signing.Sign(ev.priv, cb)
	return e, cb, sig
}

func wireFor(t *testing.T, deviceID string, events ...testEvent) []map[string]any {
	t.Helper()
	out := make([]map[string]any, 0, len(events))
	for _, ev := range events {
		ev.deviceID = deviceID
		e, cb, sig := makeEvent(t, ev)
		out = append(out, map[string]any{
			"key_id":    e.KeyID,
			"envelope":  base64.StdEncoding.EncodeToString(cb),
			"signature": sig,
		})
	}
	return out
}

func postIngest(t *testing.T, h *Handler, deviceID string, events []map[string]any) (int, ingestResponse, []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"device_id": deviceID, "events": events})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/v1/ingest", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var resp ingestResponse
	json.Unmarshal(rr.Body.Bytes(), &resp)
	return rr.Code, resp, rr.Body.Bytes()
}

func TestIngestValidBatchReplayAndChain(t *testing.T) {
	pool := setupPool(t)
	anchors := newAnchorStore(t)
	deviceID, _, priv := newDevice(t, pool, "k1")
	h := &Handler{Pool: pool, Anchors: anchors, MaxBatch: 500, MaxBodyBytes: 4 * 1024 * 1024, OperatorToken: "tok"}

	events := wireFor(t, deviceID,
		testEvent{seq: 1, priv: priv},
		testEvent{seq: 2, priv: priv, payload: `{"lat":2.0}`},
	)
	code, resp, body := postIngest(t, h, deviceID, events)
	if code != http.StatusOK {
		t.Fatalf("code %d body %s", code, body)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}
	for _, r := range resp.Results {
		if r.Status != "accepted" {
			t.Fatalf("expected accepted, got %+v", r)
		}
	}

	var recordedAt time.Time
	if err := pool.QueryRow(t.Context(), `SELECT recorded_at FROM events WHERE device_id=$1 AND seq=1`, deviceID).Scan(&recordedAt); err != nil {
		t.Fatal(err)
	}
	if !recordedAt.Equal(time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected recorded_at %v", recordedAt)
	}
	var sig string
	if err := pool.QueryRow(t.Context(), `SELECT signature FROM events WHERE device_id=$1 AND seq=1`, deviceID).Scan(&sig); err != nil {
		t.Fatal(err)
	}
	if sig == "" {
		t.Fatal("signature not stored")
	}

	if idx, err := pool.VerifyChain(t.Context(), deviceID, anchors); err != nil {
		t.Fatalf("verify chain failed at %d: %v", idx, err)
	}

	// Replay is idempotent.
	code, resp, body = postIngest(t, h, deviceID, events)
	if code != http.StatusOK {
		t.Fatalf("replay code %d body %s", code, body)
	}
	for _, r := range resp.Results {
		if r.Status != "duplicate" {
			t.Fatalf("expected duplicate, got %+v", r)
		}
	}
	var count int
	pool.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE device_id=$1`, deviceID).Scan(&count)
	if count != 2 {
		t.Fatalf("expected 2 events, got %d", count)
	}
}

func TestIngestOneBadEventDoesNotBlockRest(t *testing.T) {
	pool := setupPool(t)
	anchors := newAnchorStore(t)
	deviceID, _, priv := newDevice(t, pool, "k1")
	h := &Handler{Pool: pool, Anchors: anchors, MaxBatch: 500, MaxBodyBytes: 4 * 1024 * 1024, OperatorToken: "tok"}

	// Event 1: valid signature over a different envelope (bad signature on the sent bytes).
	_, _, goodSig := makeEvent(t, testEvent{deviceID: deviceID, keyID: "k1", seq: 99, priv: priv})
	badBytes, err := (envelope.Envelope{
		Version: 1, EventID: uuid.New().String(), DeviceID: deviceID, KeyID: "k1", Seq: 1,
		RecordedAt: "2026-12-31T10:00:00Z", Type: "gps.fix", Payload: json.RawMessage(`{"tampered":true}`),
	}).CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	badEvent := map[string]any{
		"key_id":    "k1",
		"envelope":  base64.StdEncoding.EncodeToString(badBytes),
		"signature": goodSig,
	}
	// Event 2: invalid base64.
	badBase64 := map[string]any{"key_id": "k1", "envelope": "!!!", "signature": "x"}
	// Event 3: valid event.
	goodEvents := wireFor(t, deviceID, testEvent{seq: 1, priv: priv})

	events := append([]map[string]any{badEvent, badBase64}, goodEvents...)
	code, resp, body := postIngest(t, h, deviceID, events)
	if code != http.StatusOK {
		t.Fatalf("code %d body %s", code, body)
	}
	if len(resp.Results) != 3 {
		t.Fatalf("expected 3 results, got %d: %s", len(resp.Results), body)
	}
	if resp.Results[0].Status != "rejected" || resp.Results[0].Reason != "bad_signature" {
		t.Fatalf("expected bad_signature rejection, got %+v", resp.Results[0])
	}
	if resp.Results[1].Status != "rejected" || resp.Results[1].Reason != "bad_base64" {
		t.Fatalf("expected bad_base64 rejection, got %+v", resp.Results[1])
	}
	if resp.Results[2].Status != "accepted" || resp.Results[2].Index != 2 {
		t.Fatalf("expected accepted event, got %+v", resp.Results[2])
	}
	var count int
	pool.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE device_id=$1`, deviceID).Scan(&count)
	if count != 1 {
		t.Fatalf("expected 1 stored event, got %d", count)
	}

	// Seq conflict is also a per-event status and does not block the next event.
	conflict := wireFor(t, deviceID, testEvent{seq: 1, priv: priv})
	next := wireFor(t, deviceID, testEvent{seq: 2, priv: priv})
	code, resp, body = postIngest(t, h, deviceID, append(conflict, next...))
	if code != http.StatusOK {
		t.Fatalf("code %d body %s", code, body)
	}
	if resp.Results[0].Status != "rejected" || resp.Results[0].Reason != "seq_conflict" {
		t.Fatalf("expected seq_conflict, got %+v", resp.Results[0])
	}
	if resp.Results[1].Status != "accepted" {
		t.Fatalf("expected seq 2 accepted, got %+v", resp.Results[1])
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, anchors); err != nil {
		t.Fatalf("verify chain: %v", err)
	}
}

func TestIngestDeviceAndKeyChecks(t *testing.T) {
	pool := setupPool(t)
	deviceID, _, priv := newDevice(t, pool, "k1")
	h := &Handler{Pool: pool, Anchors: newAnchorStore(t), MaxBatch: 500, MaxBodyBytes: 4 * 1024 * 1024}

	// Wrong device id in request.
	code, _, _ := postIngest(t, h, uuid.New().String(), wireFor(t, deviceID, testEvent{seq: 1, priv: priv}))
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown device, got %d", code)
	}

	// Revoked key.
	if err := pool.RevokeKey(t.Context(), deviceID, "k1"); err != nil {
		t.Fatal(err)
	}
	code, resp, _ := postIngest(t, h, deviceID, wireFor(t, deviceID, testEvent{seq: 1, priv: priv}))
	if code != http.StatusOK || resp.Results[0].Status != "rejected" || resp.Results[0].Reason != "key_revoked" {
		t.Fatalf("expected key_revoked, got code %d resp %+v", code, resp)
	}
}

func TestKeyAddDoesNotOverwrite(t *testing.T) {
	pool := setupPool(t)
	deviceID, pub, _ := newDevice(t, pool, "k1")
	pub2, _, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.AddKey(t.Context(), deviceID, "k1", pub2, "active"); err != db.ErrKeyExists {
		t.Fatalf("expected ErrKeyExists, got %v", err)
	}
	k, err := pool.GetKey(t.Context(), deviceID, "k1")
	if err != nil || k == nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.PublicKey, pub) {
		t.Fatal("existing public key was overwritten")
	}
	if err := pool.AddKey(t.Context(), deviceID, "k2", pub2, "active"); err != nil {
		t.Fatalf("new key id should be allowed: %v", err)
	}
}

func TestAdminRegisterAcceptsPublicKeyAndNeverReturnsPrivateKey(t *testing.T) {
	pool := setupPool(t)
	anchors := newAnchorStore(t)
	h := &AdminHandler{Pool: pool, Anchors: anchors, OperatorToken: "tok"}
	deviceID := uuid.New().String()
	pub, _, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"device_id": deviceID, "key_id": "k1", "public_key": signing.EncodePublicKeyHex(pub)}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/v1/admin/devices", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer tok")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("register code %d body %s", rr.Code, rr.Body.String())
	}
	if bytes.Contains(rr.Body.Bytes(), []byte("private_key")) {
		t.Fatalf("server returned a private key: %s", rr.Body.String())
	}
	k, err := pool.GetKey(t.Context(), deviceID, "k1")
	if err != nil || k == nil || !bytes.Equal(k.PublicKey, pub) {
		t.Fatalf("registered public key mismatch: %v", err)
	}

	// Adding the same key_id again must not overwrite it.
	raw2, _ := json.Marshal(map[string]any{"device_id": deviceID, "key_id": "k1", "public_key": signing.EncodePublicKeyHex(mustKey(t))})
	req2 := httptest.NewRequest("POST", "/v1/admin/devices", bytes.NewReader(raw2))
	req2.Header.Set("Authorization", "Bearer tok")
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusConflict {
		t.Fatalf("expected 409 on existing key, got %d body %s", rr2.Code, rr2.Body.String())
	}
	k2, _ := pool.GetKey(t.Context(), deviceID, "k1")
	if !bytes.Equal(k2.PublicKey, pub) {
		t.Fatal("key was overwritten on conflict")
	}

	// Adding a new key through the keys endpoint also never returns a private key.
	pub3, _, _ := signing.GenerateKey()
	raw3, _ := json.Marshal(map[string]any{"key_id": "k2", "public_key": signing.EncodePublicKeyHex(pub3)})
	req3 := httptest.NewRequest("POST", "/v1/admin/devices/"+deviceID+"/keys", bytes.NewReader(raw3))
	req3.Header.Set("Authorization", "Bearer tok")
	rr3 := httptest.NewRecorder()
	h.ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusOK {
		t.Fatalf("add key code %d body %s", rr3.Code, rr3.Body.String())
	}
	if bytes.Contains(rr3.Body.Bytes(), []byte("private_key")) {
		t.Fatalf("server returned a private key: %s", rr3.Body.String())
	}
}

func mustKey(t *testing.T) []byte {
	t.Helper()
	pub, _, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestVerifyChainCatchesColumnTamperingAndDeletion(t *testing.T) {
	pool := setupPool(t)
	anchors := newAnchorStore(t)
	deviceID, _, priv := newDevice(t, pool, "k1")
	h := &Handler{Pool: pool, Anchors: anchors, MaxBatch: 500, MaxBodyBytes: 4 * 1024 * 1024}
	events := wireFor(t, deviceID,
		testEvent{seq: 1, priv: priv},
		testEvent{seq: 2, priv: priv},
		testEvent{seq: 3, priv: priv},
	)
	code, resp, body := postIngest(t, h, deviceID, events)
	if code != http.StatusOK {
		t.Fatalf("code %d body %s", code, body)
	}
	for _, r := range resp.Results {
		if r.Status != "accepted" {
			t.Fatalf("expected accepted, got %+v", r)
		}
	}
	if idx, err := pool.VerifyChain(t.Context(), deviceID, anchors); err != nil {
		t.Fatalf("verify chain failed at %d: %v", idx, err)
	}

	// Tamper recorded_at column.
	if _, err := pool.Exec(t.Context(), `UPDATE events SET recorded_at = recorded_at + interval '1 hour' WHERE device_id=$1 AND seq=1`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, anchors); err == nil {
		t.Fatal("expected recorded_at tampering to be detected")
	}
	if _, err := pool.Exec(t.Context(), `UPDATE events SET recorded_at = recorded_at - interval '1 hour' WHERE device_id=$1 AND seq=1`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, anchors); err != nil {
		t.Fatalf("restore failed: %v", err)
	}

	// Tamper key_id column.
	if _, err := pool.Exec(t.Context(), `UPDATE events SET key_id='other' WHERE device_id=$1 AND seq=2`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, anchors); err == nil {
		t.Fatal("expected key_id tampering to be detected")
	}
	if _, err := pool.Exec(t.Context(), `UPDATE events SET key_id='k1' WHERE device_id=$1 AND seq=2`, deviceID); err != nil {
		t.Fatal(err)
	}

	// Tamper stored signature.
	if _, err := pool.Exec(t.Context(), `UPDATE events SET signature=$2 WHERE device_id=$1 AND seq=3`, deviceID, signing.Sign(priv, []byte("wrong"))); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, anchors); err == nil {
		t.Fatal("expected signature tampering to be detected")
	}
	// Restore by re-ingesting is not possible (duplicate); verify that deletion is caught too.
	if _, err := pool.Exec(t.Context(), `DELETE FROM events WHERE device_id=$1 AND seq=3`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, anchors); err == nil {
		t.Fatal("expected deleted tail event to be caught by the anchor")
	}

	// Deleting all events must also fail against the existing anchor.
	if _, err := pool.Exec(t.Context(), `DELETE FROM events WHERE device_id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, anchors); err == nil {
		t.Fatal("expected deleted events to be caught by the anchor")
	}
}

func TestDeleteThenRestartDoesNotCoverUp(t *testing.T) {
	pool := setupPool(t)
	dir := t.TempDir()
	keyPath := dir + "/anchor.key"
	logPath := dir + "/anchors.jsonl"
	anchors, err := anchor.Open(keyPath, logPath)
	if err != nil {
		t.Fatal(err)
	}
	deviceID, _, priv := newDevice(t, pool, "k1")
	h := &Handler{Pool: pool, Anchors: anchors, MaxBatch: 500, MaxBodyBytes: 4 * 1024 * 1024}
	events := wireFor(t, deviceID,
		testEvent{seq: 1, priv: priv},
		testEvent{seq: 2, priv: priv},
		testEvent{seq: 3, priv: priv},
	)
	code, resp, body := postIngest(t, h, deviceID, events)
	if code != http.StatusOK {
		t.Fatalf("code %d body %s", code, body)
	}
	for _, r := range resp.Results {
		if r.Status != "accepted" {
			t.Fatalf("expected accepted, got %+v", r)
		}
	}

	// Restarting the server and anchoring the healthy chain still works.
	restarted, err := anchor.Open(keyPath, logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.AnchorLatest(t.Context(), restarted); err != nil {
		t.Fatalf("healthy restart should anchor: %v", err)
	}
	beforeDelete := restarted.History(deviceID)

	// Delete the newest event, then restart the server and try to anchor again.
	if _, err := pool.Exec(t.Context(), `DELETE FROM events WHERE device_id=$1 AND seq=3`, deviceID); err != nil {
		t.Fatal(err)
	}
	restartedAfterDelete, err := anchor.Open(keyPath, logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.AnchorLatest(t.Context(), restartedAfterDelete); err == nil {
		t.Fatal("expected periodic anchoring to refuse the shortened chain")
	}
	if err := pool.AnchorDevice(t.Context(), restartedAfterDelete, deviceID); err == nil {
		t.Fatal("expected per-device anchoring to refuse the shortened chain")
	}
	afterDelete := restartedAfterDelete.History(deviceID)
	if len(afterDelete) != len(beforeDelete) {
		t.Fatalf("anchor log changed for the tampered device: before=%d after=%d", len(beforeDelete), len(afterDelete))
	}
	if _, err := pool.VerifyChain(t.Context(), deviceID, restartedAfterDelete); err == nil {
		t.Fatal("verify-chain should fail after deleting the newest event")
	}
}

func TestIngestOversizedBody(t *testing.T) {
	pool := setupPool(t)
	deviceID := uuid.New().String()
	pool.CreateDevice(t.Context(), deviceID)
	h := &Handler{Pool: pool, Anchors: newAnchorStore(t), MaxBatch: 500, MaxBodyBytes: 100}
	big := []byte(`{"x":"` + string(bytes.Repeat([]byte("a"), 200)) + `"}`)
	req := httptest.NewRequest("POST", "/v1/ingest", bytes.NewReader(big))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 got %d", rr.Code)
	}
}
