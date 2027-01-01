package chainhash

import (
	"crypto/sha256"
	"encoding/hex"
)

func Compute(prevHash []byte, canonicalEnvelopeBytes []byte, eventID string) []byte {
	h := sha256.New()
	h.Write(prevHash)
	h.Write(canonicalEnvelopeBytes)
	h.Write([]byte(eventID))
	return h.Sum(nil)
}

// Here canonicalEnvelopeBytes should be the full canonical bytes INCLUDING domain prefix?
// In ingest we will store envelope_bytes = canonical bytes (with prefix). For chain we use stored envelope_bytes.
// Compute uses prev || stored_envelope_bytes || event_id.

func Hex(b []byte) string { return hex.EncodeToString(b) }
