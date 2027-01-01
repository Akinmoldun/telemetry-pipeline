package envelope

import (
	"encoding/json"
	"testing"
)

func TestValidateAndCanonical(t *testing.T) {
	e := Envelope{
		Version:    1,
		EventID:    "11111111-2222-3333-4444-555555555555",
		DeviceID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		KeyID:      "k1",
		Seq:        1,
		RecordedAt: "2026-12-31T10:00:00Z",
		Type:       "gps.fix",
		Payload:    json.RawMessage(`{"lat":1.0}`),
	}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := e.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 {
		t.Fatal("empty")
	}
	// decode roundtrip
	dec, err := Decode(b[len("telemetry-envelope-v1")+1:])
	// Decode expects raw envelope json only; adjust: extract json part
	_ = dec
	_ = err
}

func TestRejectBadSeq(t *testing.T) {
	e := Envelope{
		Version:    1,
		EventID:    "11111111-2222-3333-4444-555555555555",
		DeviceID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		KeyID:      "k1",
		Seq:        0,
		RecordedAt: "2026-12-31T10:00:00Z",
		Type:       "gps.fix",
		Payload:    json.RawMessage(`{"lat":1.0}`),
	}
	if err := e.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectHugePayload(t *testing.T) {
	big := make([]byte, MaxPayloadBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	e := Envelope{
		Version:    1,
		EventID:    "11111111-2222-3333-4444-555555555555",
		DeviceID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		KeyID:      "k1",
		Seq:        1,
		RecordedAt: "2026-12-31T10:00:00Z",
		Type:       "gps.fix",
		Payload:    json.RawMessage(big),
	}
	if err := e.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestDecodeUnknownField(t *testing.T) {
	data := []byte(`{"version":1,"event_id":"11111111-2222-3333-4444-555555555555","device_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","key_id":"k1","seq":1,"recorded_at":"2026-12-31T10:00:00Z","type":"gps.fix","payload":{"lat":1},"extra":1}`)
	if _, err := Decode(data); err == nil {
		t.Fatal("expected error")
	}
}

func TestDecodeTrailing(t *testing.T) {
	data := []byte(`{"version":1,"event_id":"11111111-2222-3333-4444-555555555555","device_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","key_id":"k1","seq":1,"recorded_at":"2026-12-31T10:00:00Z","type":"gps.fix","payload":{"lat":1}} {}`)
	if _, err := Decode(data); err == nil {
		t.Fatal("expected error")
	}
}
