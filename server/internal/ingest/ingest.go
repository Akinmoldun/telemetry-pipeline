package ingest

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"telemetry-pipeline/server/internal/anchor"
	"telemetry-pipeline/server/internal/chainhash"
	"telemetry-pipeline/server/internal/db"
	"telemetry-pipeline/server/internal/envelope"
	"telemetry-pipeline/server/internal/signing"
)

type IngestEvent struct {
	KeyID     string `json:"key_id"`
	Envelope  string `json:"envelope"` // base64 of the exact signed canonical bytes
	Signature string `json:"signature"`
}

type ingestRequest struct {
	DeviceID string        `json:"device_id"`
	Events   []IngestEvent `json:"events"`
}

type eventStatus struct {
	Index   int    `json:"index"`
	EventID string `json:"event_id,omitempty"`
	Status  string `json:"status"` // accepted, duplicate, rejected
	Reason  string `json:"reason,omitempty"`
}

type ingestResponse struct {
	Results []eventStatus `json:"results"`
}

type Handler struct {
	Pool          *db.Pool
	Anchors       *anchor.Store
	MaxBatch      int
	MaxBodyBytes  int64
	OperatorToken string
}

type prepared struct {
	valid bool
	env   envelope.Envelope
	sig   string
	cb    []byte
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.MaxBodyBytes)
	var req ingestRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "too_large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad_request", http.StatusBadRequest)
		return
	}
	if req.DeviceID == "" {
		http.Error(w, "bad_request", http.StatusBadRequest)
		return
	}
	if len(req.Events) == 0 || len(req.Events) > h.MaxBatch {
		http.Error(w, "bad_batch_size", http.StatusBadRequest)
		return
	}

	dev, err := h.Pool.GetDevice(r.Context(), req.DeviceID)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	if dev == nil || dev.Status != "active" {
		http.Error(w, "unknown_device", http.StatusUnauthorized)
		return
	}

	results := make([]eventStatus, len(req.Events))
	preps := make([]prepared, len(req.Events))
	anyValid := false
	for i, ev := range req.Events {
		results[i] = eventStatus{Index: i}
		raw, err := base64.StdEncoding.DecodeString(ev.Envelope)
		if err != nil || len(raw) == 0 {
			results[i].Status = "rejected"
			results[i].Reason = "bad_base64"
			continue
		}
		if ev.KeyID == "" {
			results[i].Status = "rejected"
			results[i].Reason = "missing_key_id"
			continue
		}
		k, err := h.Pool.GetKey(r.Context(), req.DeviceID, ev.KeyID)
		if err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
		if k == nil {
			results[i].Status = "rejected"
			results[i].Reason = "unknown_key"
			continue
		}
		if k.Status == "revoked" {
			results[i].Status = "rejected"
			results[i].Reason = "key_revoked"
			continue
		}
		// Verify the exact bytes that the device signed, then parse them.
		if !signing.Verify(k.PublicKey, raw, ev.Signature) {
			results[i].Status = "rejected"
			results[i].Reason = "bad_signature"
			continue
		}
		env, err := envelope.ParseCanonical(raw)
		if err != nil {
			results[i].Status = "rejected"
			results[i].Reason = "bad_envelope:" + err.Error()
			continue
		}
		if env.DeviceID != req.DeviceID {
			results[i].Status = "rejected"
			results[i].Reason = "device_mismatch"
			continue
		}
		if env.KeyID != ev.KeyID {
			results[i].Status = "rejected"
			results[i].Reason = "key_mismatch"
			continue
		}
		if _, err := env.RecordedAtTime(); err != nil {
			results[i].Status = "rejected"
			results[i].Reason = "bad_recorded_at"
			continue
		}
		results[i].EventID = env.EventID
		preps[i] = prepared{valid: true, env: env, sig: ev.Signature, cb: raw}
		anyValid = true
	}

	if !anyValid {
		writeResults(w, results)
		return
	}

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(r.Context())

	if err := h.Pool.EnsureDeviceSeq(r.Context(), tx, req.DeviceID); err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	last, err := h.Pool.GetLastSeq(r.Context(), tx, req.DeviceID)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	prevHash, err := h.Pool.LastHash(r.Context(), tx, req.DeviceID)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	accepted := 0
	for i, p := range preps {
		if !p.valid {
			continue
		}
		exists, err := h.Pool.EventExists(r.Context(), tx, p.env.EventID)
		if err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
		if exists {
			results[i].Status = "duplicate"
			continue
		}
		if p.env.Seq <= last {
			seqExists, err := h.Pool.SeqExists(r.Context(), tx, req.DeviceID, p.env.Seq)
			if err != nil {
				http.Error(w, "server_error", http.StatusInternalServerError)
				return
			}
			results[i].Status = "rejected"
			if seqExists {
				results[i].Reason = "seq_conflict"
			} else {
				results[i].Reason = "stale_seq"
			}
			continue
		}
		if p.env.Seq > last+1 && last > 0 {
			log.Printf("seq_gap device=%s from=%d to=%d", req.DeviceID, last+1, p.env.Seq-1)
		}
		hash := chainhash.Compute(prevHash, p.cb, p.env.EventID)
		recordedAt, _ := p.env.RecordedAtTime()
		sub, err := tx.Begin(r.Context())
		if err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
		err = h.Pool.InsertEvent(r.Context(), sub, db.InsertEventParams{
			EventID:       p.env.EventID,
			DeviceID:      req.DeviceID,
			KeyID:         p.env.KeyID,
			Seq:           p.env.Seq,
			RecordedAt:    recordedAt,
			Type:          p.env.Type,
			Payload:       p.env.Payload,
			EnvelopeBytes: p.cb,
			Signature:     p.sig,
			PrevHash:      prevHash,
			Hash:          hash,
		})
		if err != nil {
			_ = sub.Rollback(r.Context())
			log.Printf("insert rejected event=%s: %v", p.env.EventID, err)
			results[i].Status = "rejected"
			results[i].Reason = "db_insert_failed"
			continue
		}
		if err := sub.Commit(r.Context()); err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
		prevHash = hash
		last = p.env.Seq
		accepted++
		results[i].Status = "accepted"
	}

	if accepted > 0 {
		if err := h.Pool.UpdateLastSeq(r.Context(), tx, req.DeviceID, last); err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	if accepted > 0 && h.Anchors != nil {
		if err := h.Pool.AnchorDevice(r.Context(), h.Anchors, req.DeviceID); err != nil {
			log.Printf("anchor error device=%s: %v", req.DeviceID, err)
		}
	}
	writeResults(w, results)
}

func writeResults(w http.ResponseWriter, results []eventStatus) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(ingestResponse{Results: results})
}
