package ingest

import (
	"encoding/json"
	"net/http"
	"strconv"

	"telemetry-pipeline/server/internal/auth"
	"telemetry-pipeline/server/internal/db"
)

type ReadHandler struct {
	Pool          *db.Pool
	OperatorToken string
}

func (h *ReadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	deviceFilter := r.URL.Query().Get("device_id")

	isOp := auth.OperatorOK(r, h.OperatorToken)
	var deviceID string
	if !isOp {
		// Device auth signs the full request URI (path and query) plus timestamp.
		msg := []byte(r.URL.RequestURI() + "\n" + r.Header.Get(auth.TimestampHeader))
		did, _, ok := auth.DeviceAuth(r, h.Pool, msg)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		deviceID = did
		// device sees only own events
		deviceFilter = deviceID
	}

	rows, err := h.Pool.ListEventsOperator(r.Context(), deviceFilter, after, limit)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"events": rows})
}
