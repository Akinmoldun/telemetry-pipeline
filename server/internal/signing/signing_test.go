package signing

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"telemetry-pipeline/server/internal/envelope"
)

func TestSignVerify(t *testing.T) {
	pub, priv, _ := GenerateKey()
	e := envelope.Envelope{
		Version:    1,
		EventID:    "11111111-2222-3333-4444-555555555555",
		DeviceID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		KeyID:      "k1",
		Seq:        1,
		RecordedAt: "2026-12-31T10:00:00Z",
		Type:       "gps.fix",
		Payload:    json.RawMessage(`{"lat":1.0}`),
	}
	cb, _ := e.CanonicalBytes()
	sig := Sign(priv, cb)
	if !Verify(pub, cb, sig) {
		t.Fatal("verify failed")
	}
	// tamper
	e2 := e
	e2.Seq = 2
	cb2, _ := e2.CanonicalBytes()
	if Verify(pub, cb2, sig) {
		t.Fatal("should fail")
	}
	_ = hex.EncodeToString
}

func TestWrongKey(t *testing.T) {
	_, priv, _ := GenerateKey()
	pub2, _, _ := GenerateKey()
	e := envelope.Envelope{
		Version:    1,
		EventID:    "11111111-2222-3333-4444-555555555555",
		DeviceID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		KeyID:      "k1",
		Seq:        1,
		RecordedAt: "2026-12-31T10:00:00Z",
		Type:       "gps.fix",
		Payload:    json.RawMessage(`{"lat":1.0}`),
	}
	cb, _ := e.CanonicalBytes()
	sig := Sign(priv, cb)
	if Verify(pub2, cb, sig) {
		t.Fatal("wrong key should fail")
	}
}

func TestBadSigEncoding(t *testing.T) {
	pub, _, _ := GenerateKey()
	e := envelope.Envelope{
		Version:    1,
		EventID:    "11111111-2222-3333-4444-555555555555",
		DeviceID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		KeyID:      "k1",
		Seq:        1,
		RecordedAt: "2026-12-31T10:00:00Z",
		Type:       "gps.fix",
		Payload:    json.RawMessage(`{"lat":1.0}`),
	}
	cb, _ := e.CanonicalBytes()
	if Verify(pub, cb, "zzz") {
		t.Fatal("bad hex should fail")
	}
	if Verify(pub, cb, "") {
		t.Fatal("empty should fail")
	}
}
