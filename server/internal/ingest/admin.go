package ingest

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"telemetry-pipeline/server/internal/anchor"
	"telemetry-pipeline/server/internal/auth"
	"telemetry-pipeline/server/internal/db"
	"telemetry-pipeline/server/internal/signing"

	"github.com/google/uuid"
)

type AdminHandler struct {
	Pool          *db.Pool
	Anchors       *anchor.Store
	OperatorToken string
}

func (h *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !auth.OperatorOK(r, h.OperatorToken) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/admin")
	switch {
	case r.Method == http.MethodPost && path == "/devices":
		h.registerDevice(w, r)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/revoke"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/devices/"), "/revoke")
		h.revokeDevice(w, r, id)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/keys"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/devices/"), "/keys")
		h.addKey(w, r, id)
	case r.Method == http.MethodGet && path == "/verify-chain":
		h.verifyChain(w, r)
	default:
		http.NotFound(w, r)
	}
}

func parsePublicKeyHex(s string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if _, err := signing.ParsePublicKey(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func (h *AdminHandler) registerDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceID  string `json:"device_id"`
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad_request", http.StatusBadRequest)
		return
	}
	if body.DeviceID == "" {
		body.DeviceID = uuid.New().String()
	}
	if _, err := uuid.Parse(body.DeviceID); err != nil {
		http.Error(w, "bad_device_id", http.StatusBadRequest)
		return
	}
	if body.KeyID == "" {
		body.KeyID = "default"
	}
	if len(body.KeyID) > 128 {
		http.Error(w, "bad_key_id", http.StatusBadRequest)
		return
	}
	pub, err := parsePublicKeyHex(body.PublicKey)
	if err != nil {
		http.Error(w, "bad_public_key", http.StatusBadRequest)
		return
	}
	if err := h.Pool.CreateDevice(r.Context(), body.DeviceID); err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	if err := h.Pool.AddKey(r.Context(), body.DeviceID, body.KeyID, pub, "active"); err != nil {
		if errors.Is(err, db.ErrKeyExists) {
			http.Error(w, "key_exists", http.StatusConflict)
			return
		}
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	if _, err := h.Pool.Exec(r.Context(), `INSERT INTO device_seq(device_id,last_seq) VALUES($1,0) ON CONFLICT DO NOTHING`, body.DeviceID); err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"device_id":  body.DeviceID,
		"key_id":     body.KeyID,
		"public_key": hex.EncodeToString(pub),
		"status":     "active",
	})
}

func (h *AdminHandler) revokeDevice(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		KeyID string `json:"key_id"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	if body.KeyID == "" {
		body.KeyID = "default"
	}
	if err := h.Pool.RevokeKey(r.Context(), id, body.KeyID); err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AdminHandler) addKey(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
		Status    string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad_request", http.StatusBadRequest)
		return
	}
	if body.KeyID == "" || len(body.KeyID) > 128 {
		http.Error(w, "bad_key_id", http.StatusBadRequest)
		return
	}
	if body.Status == "" {
		body.Status = "active"
	}
	if body.Status != "active" && body.Status != "rotated" && body.Status != "revoked" {
		http.Error(w, "bad_status", http.StatusBadRequest)
		return
	}
	pub, err := parsePublicKeyHex(body.PublicKey)
	if err != nil {
		http.Error(w, "bad_public_key", http.StatusBadRequest)
		return
	}
	dev, err := h.Pool.GetDevice(r.Context(), id)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	if dev == nil {
		http.Error(w, "unknown_device", http.StatusNotFound)
		return
	}
	if err := h.Pool.AddKey(r.Context(), id, body.KeyID, pub, body.Status); err != nil {
		if errors.Is(err, db.ErrKeyExists) {
			http.Error(w, "key_exists", http.StatusConflict)
			return
		}
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"device_id":  id,
		"key_id":     body.KeyID,
		"public_key": hex.EncodeToString(pub),
		"status":     body.Status,
	})
}

func (h *AdminHandler) verifyChain(w http.ResponseWriter, r *http.Request) {
	deviceID := r.URL.Query().Get("device_id")
	if deviceID == "" {
		http.Error(w, "bad_request", http.StatusBadRequest)
		return
	}
	if _, err := uuid.Parse(deviceID); err != nil {
		http.Error(w, "bad_device_id", http.StatusBadRequest)
		return
	}
	dev, err := h.Pool.GetDevice(r.Context(), deviceID)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	if dev == nil {
		http.Error(w, "unknown_device", http.StatusNotFound)
		return
	}
	idx, err := h.Pool.VerifyChain(r.Context(), deviceID, h.Anchors)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "broken_at": idx, "error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}
