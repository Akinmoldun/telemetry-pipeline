package outbox

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type Outbox struct {
	db *sql.DB
}

func Open(path string) (*Outbox, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	o := &Outbox{db: db}
	if err := o.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return o, nil
}

func (o *Outbox) Close() error { return o.db.Close() }

func (o *Outbox) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS outbox (
			event_id TEXT PRIMARY KEY,
			device_id TEXT NOT NULL,
			seq INTEGER NOT NULL,
			envelope_bytes BLOB NOT NULL,
			signature TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending',
			attempts INTEGER NOT NULL DEFAULT 0,
			next_try_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
	}
	for _, s := range stmts {
		if _, err := o.db.Exec(s); err != nil {
			return err
		}
	}
	return nil
}

func (o *Outbox) GetMeta(key string) (string, error) {
	var v string
	err := o.db.QueryRow(`SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (o *Outbox) SetMeta(key, value string) error {
	_, err := o.db.Exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (o *Outbox) GetDeviceID() (string, error) { return o.GetMeta("device_id") }
func (o *Outbox) SetDeviceID(id string) error  { return o.SetMeta("device_id", id) }
func (o *Outbox) GetLastSeq() (int64, error) {
	v, err := o.GetMeta("last_seq")
	if err != nil || v == "" {
		return 0, err
	}
	var n int64
	fmt.Sscanf(v, "%d", &n)
	return n, nil
}

func parseEnvSeq(envBytes []byte) (string, int64, error) {
	// envBytes is canonical bytes: prefix + 0x00 + json
	idx := -1
	for i, b := range envBytes {
		if b == 0x00 {
			idx = i + 1
			break
		}
	}
	data := envBytes
	if idx >= 0 {
		data = envBytes[idx:]
	}
	var env struct {
		EventID string `json:"event_id"`
		Seq     int64  `json:"seq"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return "", 0, err
	}
	return env.EventID, env.Seq, nil
}

func (o *Outbox) Record(deviceID string, envBytes []byte, sig string) (string, int64, error) {
	eventID, seq, err := parseEnvSeq(envBytes)
	if err != nil {
		return "", 0, err
	}
	if seq <= 0 {
		return "", 0, fmt.Errorf("bad seq")
	}
	tx, err := o.db.Begin()
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()

	var last int64
	v, err := func() (string, error) {
		var s string
		e := tx.QueryRow(`SELECT value FROM meta WHERE key='last_seq'`).Scan(&s)
		if e == sql.ErrNoRows {
			return "", nil
		}
		return s, e
	}()
	if err != nil {
		return "", 0, err
	}
	if v != "" {
		fmt.Sscanf(v, "%d", &last)
	}
	if seq != last+1 {
		// allow only strictly increasing by 1 for recorded events
		// but be lenient: require seq > last
		if seq <= last {
			return "", 0, fmt.Errorf("stale seq")
		}
	}
	if _, err := tx.Exec(`INSERT INTO meta(key,value) VALUES('last_seq',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, fmt.Sprintf("%d", seq)); err != nil {
		return "", 0, err
	}
	if _, err := tx.Exec(`INSERT INTO outbox(event_id,device_id,seq,envelope_bytes,signature,status,next_try_at) VALUES(?,?,?,?,?,'pending',?)`,
		eventID, deviceID, seq, envBytes, sig, time.Now().Unix()); err != nil {
		return "", 0, err
	}
	if err := tx.Commit(); err != nil {
		return "", 0, err
	}
	return eventID, seq, nil
}

type PendingRow struct {
	EventID       string
	Seq           int64
	EnvelopeBytes []byte
	Signature     string
	Attempts      int
}

func (o *Outbox) ListPending(limit int) ([]PendingRow, error) {
	rows, err := o.db.Query(`SELECT event_id,seq,envelope_bytes,signature,attempts FROM outbox WHERE status='pending' ORDER BY seq ASC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingRow
	for rows.Next() {
		var r PendingRow
		if err := rows.Scan(&r.EventID, &r.Seq, &r.EnvelopeBytes, &r.Signature, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (o *Outbox) MarkDone(eventID string) error {
	_, err := o.db.Exec(`DELETE FROM outbox WHERE event_id=?`, eventID)
	return err
}

func (o *Outbox) MarkFailed(eventID string) error {
	_, err := o.db.Exec(`UPDATE outbox SET status='failed' WHERE event_id=?`, eventID)
	return err
}

func (o *Outbox) CountPending() (int, error) {
	var n int
	err := o.db.QueryRow(`SELECT count(*) FROM outbox WHERE status='pending'`).Scan(&n)
	return n, err
}

func (o *Outbox) ListFailed(limit int) ([]PendingRow, error) {
	rows, err := o.db.Query(`SELECT event_id,seq,envelope_bytes,signature,attempts FROM outbox WHERE status='failed' ORDER BY seq ASC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingRow
	for rows.Next() {
		var r PendingRow
		if err := rows.Scan(&r.EventID, &r.Seq, &r.EnvelopeBytes, &r.Signature, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (o *Outbox) CountFailed() (int, error) {
	var n int
	err := o.db.QueryRow(`SELECT count(*) FROM outbox WHERE status='failed'`).Scan(&n)
	return n, err
}

// RequeueFailed moves failed events back to pending so sync can retry them.
func (o *Outbox) RequeueFailed() (int64, error) {
	tag, err := o.db.Exec(`UPDATE outbox SET status='pending', next_try_at=? WHERE status='failed'`, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected()
}
