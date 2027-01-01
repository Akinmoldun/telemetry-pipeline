package db

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"telemetry-pipeline/server/internal/anchor"
	"telemetry-pipeline/server/internal/chainhash"
	"telemetry-pipeline/server/internal/envelope"
	"telemetry-pipeline/server/internal/signing"

	"github.com/jackc/pgx/v5"
)

var ErrKeyExists = errors.New("key already exists")

type Device struct {
	ID     string
	Status string
}

type DeviceKey struct {
	DeviceID  string
	KeyID     string
	PublicKey []byte
	Status    string // active, rotated, revoked
}

func (p *Pool) GetDevice(ctx context.Context, id string) (*Device, error) {
	var d Device
	err := p.QueryRow(ctx, `SELECT id, status FROM devices WHERE id=$1`, id).Scan(&d.ID, &d.Status)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &d, nil
}

func (p *Pool) CreateDevice(ctx context.Context, id string) error {
	_, err := p.Exec(ctx, `INSERT INTO devices(id) VALUES($1) ON CONFLICT DO NOTHING`, id)
	return err
}

// AddKey adds a key. It never overwrites an existing key_id.
func (p *Pool) AddKey(ctx context.Context, deviceID, keyID string, pub []byte, status string) error {
	tag, err := p.Exec(ctx, `INSERT INTO device_keys(device_id,key_id,public_key,status) VALUES($1,$2,$3,$4) ON CONFLICT (device_id,key_id) DO NOTHING`, deviceID, keyID, pub, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrKeyExists
	}
	return nil
}

func (p *Pool) GetKey(ctx context.Context, deviceID, keyID string) (*DeviceKey, error) {
	var k DeviceKey
	err := p.QueryRow(ctx, `SELECT device_id,key_id,public_key,status FROM device_keys WHERE device_id=$1 AND key_id=$2`, deviceID, keyID).Scan(&k.DeviceID, &k.KeyID, &k.PublicKey, &k.Status)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &k, nil
}

func (p *Pool) ListKeys(ctx context.Context, deviceID string) ([]DeviceKey, error) {
	rows, err := p.Query(ctx, `SELECT device_id,key_id,public_key,status FROM device_keys WHERE device_id=$1`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceKey
	for rows.Next() {
		var k DeviceKey
		if err := rows.Scan(&k.DeviceID, &k.KeyID, &k.PublicKey, &k.Status); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (p *Pool) RevokeKey(ctx context.Context, deviceID, keyID string) error {
	_, err := p.Exec(ctx, `UPDATE device_keys SET status='revoked', revoked_at=now() WHERE device_id=$1 AND key_id=$2`, deviceID, keyID)
	return err
}

func (p *Pool) EnsureDeviceSeq(ctx context.Context, tx pgx.Tx, deviceID string) error {
	_, err := tx.Exec(ctx, `INSERT INTO device_seq(device_id,last_seq) VALUES($1,0) ON CONFLICT DO NOTHING`, deviceID)
	return err
}

func (p *Pool) GetLastSeq(ctx context.Context, tx pgx.Tx, deviceID string) (int64, error) {
	var last int64
	err := tx.QueryRow(ctx, `SELECT last_seq FROM device_seq WHERE device_id=$1 FOR UPDATE`, deviceID).Scan(&last)
	if err != nil {
		return 0, err
	}
	return last, nil
}

func (p *Pool) LastHash(ctx context.Context, tx pgx.Tx, deviceID string) ([]byte, error) {
	var h []byte
	err := tx.QueryRow(ctx, `SELECT hash FROM events WHERE device_id=$1 ORDER BY server_seq DESC LIMIT 1`, deviceID).Scan(&h)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return h, nil
}

func (p *Pool) EventExists(ctx context.Context, tx pgx.Tx, eventID string) (bool, error) {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE event_id=$1)`, eventID).Scan(&exists)
	return exists, err
}

func (p *Pool) SeqExists(ctx context.Context, tx pgx.Tx, deviceID string, seq int64) (bool, error) {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE device_id=$1 AND seq=$2)`, deviceID, seq).Scan(&exists)
	return exists, err
}

type InsertEventParams struct {
	EventID       string
	DeviceID      string
	KeyID         string
	Seq           int64
	RecordedAt    time.Time
	Type          string
	Payload       []byte
	EnvelopeBytes []byte
	Signature     string
	PrevHash      []byte
	Hash          []byte
}

func (p *Pool) InsertEvent(ctx context.Context, tx pgx.Tx, e InsertEventParams) error {
	_, err := tx.Exec(ctx, `INSERT INTO events(server_seq,event_id,device_id,key_id,seq,recorded_at,type,payload,envelope_bytes,signature,prev_hash,hash) VALUES (DEFAULT,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		e.EventID, e.DeviceID, e.KeyID, e.Seq, e.RecordedAt, e.Type, string(e.Payload), e.EnvelopeBytes, e.Signature, e.PrevHash, e.Hash)
	return err
}

func (p *Pool) UpdateLastSeq(ctx context.Context, tx pgx.Tx, deviceID string, last int64) error {
	_, err := tx.Exec(ctx, `UPDATE device_seq SET last_seq=$1 WHERE device_id=$2`, last, deviceID)
	return err
}

type EventRow struct {
	ServerSeq  int64           `json:"server_seq"`
	EventID    string          `json:"event_id"`
	DeviceID   string          `json:"device_id"`
	KeyID      string          `json:"key_id"`
	Seq        int64           `json:"seq"`
	RecordedAt time.Time       `json:"recorded_at"`
	Type       string          `json:"type"`
	Payload    json.RawMessage `json:"payload"`
	Hash       []byte          `json:"hash"`
}

func (p *Pool) ListEvents(ctx context.Context, deviceID string, afterSeq int64, limit int) ([]EventRow, error) {
	rows, err := p.Query(ctx, `SELECT server_seq,event_id,device_id,key_id,seq,recorded_at,type,payload,hash FROM events WHERE device_id=$1 AND server_seq>$2 ORDER BY server_seq ASC LIMIT $3`, deviceID, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventRow
	for rows.Next() {
		var r EventRow
		if err := rows.Scan(&r.ServerSeq, &r.EventID, &r.DeviceID, &r.KeyID, &r.Seq, &r.RecordedAt, &r.Type, &r.Payload, &r.Hash); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Pool) ListEventsOperator(ctx context.Context, deviceID string, afterSeq int64, limit int) ([]EventRow, error) {
	if deviceID == "" {
		rows, err := p.Query(ctx, `SELECT server_seq,event_id,device_id,key_id,seq,recorded_at,type,payload,hash FROM events WHERE server_seq>$1 ORDER BY server_seq ASC LIMIT $2`, afterSeq, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []EventRow
		for rows.Next() {
			var r EventRow
			if err := rows.Scan(&r.ServerSeq, &r.EventID, &r.DeviceID, &r.KeyID, &r.Seq, &r.RecordedAt, &r.Type, &r.Payload, &r.Hash); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}
	return p.ListEvents(ctx, deviceID, afterSeq, limit)
}

type ChainHead struct {
	DeviceID  string
	ServerSeq int64
	Count     int64
	Hash      []byte
}

func (p *Pool) ChainHead(ctx context.Context, deviceID string) (*ChainHead, error) {
	var h ChainHead
	err := p.QueryRow(ctx, `SELECT e.device_id, e.server_seq, e.hash, (SELECT count(*) FROM events c WHERE c.device_id=e.device_id)
		FROM events e WHERE e.device_id=$1 ORDER BY e.server_seq DESC LIMIT 1`, deviceID).Scan(&h.DeviceID, &h.ServerSeq, &h.Hash, &h.Count)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &h, nil
}

func (p *Pool) AllChainHeads(ctx context.Context) ([]ChainHead, error) {
	rows, err := p.Query(ctx, `SELECT e.device_id, e.server_seq, e.hash, (SELECT count(*) FROM events c WHERE c.device_id=e.device_id)
		FROM events e
		WHERE e.server_seq = (SELECT max(m.server_seq) FROM events m WHERE m.device_id=e.device_id)
		ORDER BY e.device_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChainHead
	for rows.Next() {
		var h ChainHead
		if err := rows.Scan(&h.DeviceID, &h.ServerSeq, &h.Hash, &h.Count); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// checkAnchorPrefix verifies that the database still contains the chain
// prefix covered by the previous anchor.
func (p *Pool) checkAnchorPrefix(ctx context.Context, deviceID string, prev anchor.Anchor) error {
	var hash []byte
	err := p.QueryRow(ctx, `SELECT hash FROM events WHERE device_id=$1 AND server_seq=$2`, deviceID, prev.ServerSeq).Scan(&hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("ANCHOR ALERT: event at anchored server_seq %d is missing for device %s", prev.ServerSeq, deviceID)
		}
		return err
	}
	if hex.EncodeToString(hash) != prev.Hash {
		return fmt.Errorf("ANCHOR ALERT: event at anchored server_seq %d has a different hash for device %s", prev.ServerSeq, deviceID)
	}
	var count int64
	if err := p.QueryRow(ctx, `SELECT count(*) FROM events WHERE device_id=$1 AND server_seq<=$2`, deviceID, prev.ServerSeq).Scan(&count); err != nil {
		return err
	}
	if count != prev.Count {
		return fmt.Errorf("ANCHOR ALERT: %d events up to anchored server_seq %d, anchor says %d for device %s", count, prev.ServerSeq, prev.Count, deviceID)
	}
	return nil
}

func (p *Pool) AnchorDevice(ctx context.Context, store *anchor.Store, deviceID string) error {
	if prev, ok := store.Latest(deviceID); ok {
		if err := p.checkAnchorPrefix(ctx, deviceID, prev); err != nil {
			log.Printf("%v", err)
			return err
		}
	}
	head, err := p.ChainHead(ctx, deviceID)
	if err != nil {
		return err
	}
	if head == nil {
		return nil
	}
	_, err = store.Sign(head.DeviceID, head.ServerSeq, head.Count, head.Hash)
	return err
}

func (p *Pool) AnchorLatest(ctx context.Context, store *anchor.Store) error {
	heads, err := p.AllChainHeads(ctx)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(heads))
	var firstErr error
	for _, h := range heads {
		seen[h.DeviceID] = true
		if err := p.AnchorDevice(ctx, store, h.DeviceID); err != nil {
			log.Printf("ANCHOR ALERT: not signing device %s: %v", h.DeviceID, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	// Devices with anchors but no events left must fail loudly, not disappear.
	for _, id := range store.Devices() {
		if seen[id] {
			continue
		}
		if err := p.AnchorDevice(ctx, store, id); err != nil {
			log.Printf("ANCHOR ALERT: not signing device %s: %v", id, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// VerifyChain walks the hash chain for a device, checks every stored column
// against the signed envelope bytes, verifies the stored signatures, and
// compares the chain head with the latest signed anchor outside the database.
func (p *Pool) VerifyChain(ctx context.Context, deviceID string, anchors *anchor.Store) (int, error) {
	if anchors == nil {
		return -1, errors.New("anchor store required")
	}
	rows, err := p.Query(ctx, `SELECT server_seq, event_id, device_id, key_id, seq, recorded_at, type, payload, envelope_bytes, signature, prev_hash, hash
		FROM events WHERE device_id=$1 ORDER BY server_seq ASC`, deviceID)
	if err != nil {
		return -1, err
	}
	defer rows.Close()
	type row struct {
		serverSeq     int64
		eventID       string
		deviceID      string
		keyID         string
		seq           int64
		recordedAt    time.Time
		typ           string
		payload       []byte
		envelopeBytes []byte
		signature     string
		prevHash      []byte
		hash          []byte
	}
	var stored []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.serverSeq, &r.eventID, &r.deviceID, &r.keyID, &r.seq, &r.recordedAt, &r.typ, &r.payload, &r.envelopeBytes, &r.signature, &r.prevHash, &r.hash); err != nil {
			return -1, err
		}
		stored = append(stored, r)
	}
	if err := rows.Err(); err != nil {
		return -1, err
	}

	keyCache := map[string]*DeviceKey{}
	var prev []byte
	var headSeq int64
	for i, r := range stored {
		calc := chainhash.Compute(prev, r.envelopeBytes, r.eventID)
		if !bytes.Equal(calc, r.hash) {
			return i, fmt.Errorf("chain broken at index %d", i)
		}
		if i == 0 {
			if len(r.prevHash) != 0 {
				return i, fmt.Errorf("prev_hash mismatch at index %d", i)
			}
		} else if !bytes.Equal(r.prevHash, prev) {
			return i, fmt.Errorf("prev_hash mismatch at index %d", i)
		}

		env, err := envelope.ParseCanonical(r.envelopeBytes)
		if err != nil {
			return i, fmt.Errorf("envelope invalid at index %d: %w", i, err)
		}
		envTime, err := env.RecordedAtTime()
		if err != nil {
			return i, fmt.Errorf("recorded_at invalid at index %d", i)
		}
		if env.EventID != r.eventID || env.DeviceID != r.deviceID || env.KeyID != r.keyID ||
			env.Seq != r.seq || env.Type != r.typ || !envTime.Equal(r.recordedAt) {
			return i, fmt.Errorf("envelope mismatch at index %d", i)
		}
		normEnv, err := normalizeJSON(env.Payload)
		if err != nil {
			return i, fmt.Errorf("payload invalid at index %d", i)
		}
		normStored, err := normalizeJSON(r.payload)
		if err != nil || normEnv != normStored {
			return i, fmt.Errorf("payload mismatch at index %d", i)
		}

		k, ok := keyCache[r.keyID]
		if !ok {
			k, err = p.GetKey(ctx, r.deviceID, r.keyID)
			if err != nil {
				return i, err
			}
			keyCache[r.keyID] = k
		}
		if k == nil || !signing.Verify(k.PublicKey, r.envelopeBytes, r.signature) {
			return i, fmt.Errorf("signature mismatch at index %d", i)
		}
		prev = r.hash
		headSeq = r.serverSeq
	}

	history := anchors.History(deviceID)
	if len(stored) == 0 {
		if len(history) > 0 {
			return 0, errors.New("anchor exists but no events remain")
		}
		return -1, nil
	}
	if len(history) == 0 {
		return len(stored), errors.New("no anchor found for device")
	}
	for _, a := range history {
		if !anchors.Verify(a) {
			return len(stored), errors.New("anchor signature invalid")
		}
		found := false
		var countUpTo int64
		for _, r := range stored {
			if r.serverSeq <= a.ServerSeq {
				countUpTo++
			}
			if r.serverSeq == a.ServerSeq {
				found = true
				if hex.EncodeToString(r.hash) != a.Hash {
					return len(stored), fmt.Errorf("anchor mismatch at server_seq %d: events deleted or chain rewritten", a.ServerSeq)
				}
			}
		}
		if !found {
			return len(stored), fmt.Errorf("anchor mismatch: event at server_seq %d is missing (anchor count=%d)", a.ServerSeq, a.Count)
		}
		if countUpTo != a.Count {
			return len(stored), fmt.Errorf("anchor mismatch at server_seq %d: expected %d events, found %d", a.ServerSeq, a.Count, countUpTo)
		}
	}
	a, ok := anchors.Latest(deviceID)
	if !ok {
		return len(stored), errors.New("no anchor found for device")
	}
	if a.ServerSeq != headSeq || a.Count != int64(len(stored)) || a.Hash != hex.EncodeToString(prev) {
		return len(stored), fmt.Errorf("anchor mismatch: events deleted or chain rewritten (anchor count=%d server_seq=%d)", a.Count, a.ServerSeq)
	}
	return -1, nil
}

func normalizeJSON(b []byte) (string, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return string(b), err
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(b), err
	}
	return string(out), nil
}
