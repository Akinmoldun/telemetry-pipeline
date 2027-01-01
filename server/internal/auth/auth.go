package auth

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"telemetry-pipeline/server/internal/db"
	"telemetry-pipeline/server/internal/signing"
)

const DeviceIDHeader = "X-Device-ID"
const KeyIDHeader = "X-Key-ID"
const TimestampHeader = "X-Timestamp"
const SignatureHeader = "X-Signature"

func OperatorOK(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	got := strings.TrimPrefix(h, "Bearer ")
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// DeviceAuth verifies a request signature. msg is the bytes the device signed.
func DeviceAuth(r *http.Request, pool *db.Pool, msg []byte) (string, string, bool) {
	deviceID := r.Header.Get(DeviceIDHeader)
	keyID := r.Header.Get(KeyIDHeader)
	ts := r.Header.Get(TimestampHeader)
	sig := r.Header.Get(SignatureHeader)
	if deviceID == "" || keyID == "" || ts == "" || sig == "" {
		return "", "", false
	}
	// timestamp within 5 min
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return "", "", false
	}
	if time.Since(t).Abs() > 5*time.Minute {
		return "", "", false
	}
	k, err := pool.GetKey(r.Context(), deviceID, keyID)
	if err != nil || k == nil {
		return "", "", false
	}
	if k.Status == "revoked" {
		return "", "", false
	}
	// device status
	dev, err := pool.GetDevice(r.Context(), deviceID)
	if err != nil || dev == nil || dev.Status != "active" {
		return "", "", false
	}
	if !signing.Verify(k.PublicKey, msg, sig) {
		return "", "", false
	}
	return deviceID, keyID, true
}
