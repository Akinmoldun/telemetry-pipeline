package signing

import (
	"encoding/json"
	"testing"

	"telemetry-pipeline/server/internal/envelope"
)

func TestFieldTampering(t *testing.T) {
	pub, priv, _ := GenerateKey()
	base := envelope.Envelope{
		Version:    1,
		EventID:    "11111111-2222-3333-4444-555555555555",
		DeviceID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		KeyID:      "k1",
		Seq:        42,
		RecordedAt: "2026-12-31T10:00:00Z",
		Type:       "gps.fix",
		Payload:    json.RawMessage(`{"lat":1.0,"lon":2.0}`),
	}
	cb, _ := base.CanonicalBytes()
	sig := Sign(priv, cb)

	mutate := []func(*envelope.Envelope){
		func(e *envelope.Envelope) { e.Version = 2 },
		func(e *envelope.Envelope) { e.EventID = "99999999-2222-3333-4444-555555555555" },
		func(e *envelope.Envelope) { e.DeviceID = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee" },
		func(e *envelope.Envelope) { e.KeyID = "k2" },
		func(e *envelope.Envelope) { e.Seq = 43 },
		func(e *envelope.Envelope) { e.RecordedAt = "2027-01-01T00:00:00Z" },
		func(e *envelope.Envelope) { e.Type = "gps.update" },
		func(e *envelope.Envelope) { e.Payload = json.RawMessage(`{"lat":9.0}`) },
	}
	for i, m := range mutate {
		e := base
		m(&e)
		b, err := e.CanonicalBytes()
		if err != nil {
			// invalid envelope is also a rejection
			continue
		}
		if Verify(pub, b, sig) {
			t.Fatalf("case %d: verification should fail", i)
		}
	}
}
