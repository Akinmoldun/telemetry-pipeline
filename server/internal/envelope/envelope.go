package envelope

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const Prefix = "telemetry-envelope-v1"
const Version = 1
const MaxPayloadBytes = 64 * 1024
const MaxTypeLen = 128
const MaxKeyIDLen = 128

type Envelope struct {
	Version    int             `json:"version"`
	EventID    string          `json:"event_id"`
	DeviceID   string          `json:"device_id"`
	KeyID      string          `json:"key_id"`
	Seq        int64           `json:"seq"`
	RecordedAt string          `json:"recorded_at"`
	Type       string          `json:"type"`
	Payload    json.RawMessage `json:"payload"`
}

type canonicalEnvelope = Envelope

func (e Envelope) CanonicalBytes() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(canonicalEnvelope(e))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(Prefix)+1+len(b))
	out = append(out, []byte(Prefix)...)
	out = append(out, 0x00)
	out = append(out, b...)
	return out, nil
}

// ParseCanonical parses a complete canonical envelope after it was verified.
func ParseCanonical(data []byte) (Envelope, error) {
	if len(data) <= len(Prefix)+1 || !bytes.HasPrefix(data, []byte(Prefix)) || data[len(Prefix)] != 0x00 {
		return Envelope{}, fmt.Errorf("bad_prefix")
	}
	e, err := Decode(data[len(Prefix)+1:])
	if err != nil {
		return Envelope{}, err
	}
	if err := e.Validate(); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

func (e Envelope) RecordedAtTime() (time.Time, error) {
	t, err := time.Parse(time.RFC3339, e.RecordedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad_recorded_at")
	}
	return t, nil
}

func (e Envelope) Validate() error {
	if e.Version != Version {
		return fmt.Errorf("bad_version")
	}
	if _, err := uuid.Parse(e.EventID); err != nil {
		return fmt.Errorf("bad_event_id")
	}
	if _, err := uuid.Parse(e.DeviceID); err != nil {
		return fmt.Errorf("bad_device_id")
	}
	if e.KeyID == "" || len(e.KeyID) > MaxKeyIDLen {
		return fmt.Errorf("bad_key_id")
	}
	if e.Seq <= 0 {
		return fmt.Errorf("bad_seq")
	}
	if _, err := e.RecordedAtTime(); err != nil {
		return err
	}
	if e.Type == "" || len(e.Type) > MaxTypeLen {
		return fmt.Errorf("bad_type")
	}
	if len(e.Payload) == 0 {
		return fmt.Errorf("bad_payload")
	}
	if len(e.Payload) > MaxPayloadBytes {
		return fmt.Errorf("payload_too_large")
	}
	var v any
	if err := json.Unmarshal(e.Payload, &v); err != nil {
		return fmt.Errorf("bad_payload")
	}
	return nil
}

func Decode(data []byte) (Envelope, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var e Envelope
	if err := dec.Decode(&e); err != nil {
		return Envelope{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return Envelope{}, fmt.Errorf("trailing_data")
	}
	return e, nil
}
