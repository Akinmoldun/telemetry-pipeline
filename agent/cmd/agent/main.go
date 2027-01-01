package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"telemetry-pipeline/agent/internal/envelope"
	"telemetry-pipeline/agent/internal/outbox"
	"telemetry-pipeline/agent/internal/signing"

	"github.com/google/uuid"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "init-device":
		initDevice(args)
	case "record":
		recordCmd(args)
	case "outbox":
		outboxCmd(args)
	case "requeue":
		requeueCmd(args)
	case "sync":
		syncCmd(args)
	case "rotate-key":
		rotateKeyCmd(args)
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println("agent <init-device|record|outbox|requeue|sync|rotate-key> [flags]")
}

var httpClient = &http.Client{Timeout: 30 * time.Second}

func dbPath(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	return "agent.db"
}

func initDevice(args []string) {
	fs := flag.NewFlagSet("init-device", flag.ExitOnError)
	dbp := fs.String("db", "agent.db", "db path")
	deviceID := fs.String("device-id", "", "device id (optional)")
	fs.Parse(args)
	id := *deviceID
	if id == "" {
		id = uuid.New().String()
	}
	if _, err := uuid.Parse(id); err != nil {
		fmt.Println("bad device id:", err)
		os.Exit(1)
	}
	pub, priv, err := genKey()
	if err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	o, err := outbox.Open(dbPath(*dbp))
	if err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	defer o.Close()
	if err := o.SetDeviceID(id); err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	if err := o.SetMeta("private_key", hex.EncodeToString(priv)); err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	if err := o.SetMeta("key_id", "default"); err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	fmt.Printf("device_id=%s\nkey_id=default\npublic_key=%s\n", id, hex.EncodeToString(pub))
	fmt.Println("register the public key on the server with POST /v1/admin/devices")
}

func genKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

func recordCmd(args []string) {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	dbp := fs.String("db", "agent.db", "db path")
	typ := fs.String("type", "", "event type")
	payload := fs.String("payload", "{}", "json payload")
	fs.Parse(args)
	if *typ == "" {
		fmt.Println("type required")
		os.Exit(1)
	}
	o, err := outbox.Open(dbPath(*dbp))
	if err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	defer o.Close()
	deviceID, _ := o.GetDeviceID()
	if deviceID == "" {
		fmt.Println("device not initialized")
		os.Exit(1)
	}
	privHex, _ := o.GetMeta("private_key")
	priv, err := signing.LoadPrivateKey(privHex)
	if err != nil {
		fmt.Println("key err", err)
		os.Exit(1)
	}
	keyID, _ := o.GetMeta("key_id")
	if keyID == "" {
		keyID = "default"
	}
	last, _ := o.GetLastSeq()
	newSeq := last + 1
	eventID := uuid.New().String()
	env := envelope.Envelope{
		Version:    1,
		EventID:    eventID,
		DeviceID:   deviceID,
		KeyID:      keyID,
		Seq:        newSeq,
		RecordedAt: time.Now().UTC().Format(time.RFC3339),
		Type:       *typ,
		Payload:    []byte(*payload),
	}
	cb, err := env.CanonicalBytes()
	if err != nil {
		fmt.Println("canonical err", err)
		os.Exit(1)
	}
	sig := signing.Sign(priv, cb)
	_, seq, err := o.Record(deviceID, cb, sig)
	if err != nil {
		fmt.Println("record err", err)
		os.Exit(1)
	}
	fmt.Printf("recorded event_id=%s seq=%d\n", eventID, seq)
}

func outboxCmd(args []string) {
	fs := flag.NewFlagSet("outbox", flag.ExitOnError)
	dbp := fs.String("db", "agent.db", "db path")
	fs.Parse(args)
	o, err := outbox.Open(dbPath(*dbp))
	if err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	defer o.Close()
	n, _ := o.CountPending()
	fmt.Printf("pending=%d\n", n)
	rows, _ := o.ListPending(1000)
	for _, r := range rows {
		fmt.Printf("  pending %s seq=%d attempts=%d\n", r.EventID, r.Seq, r.Attempts)
	}
	failedCount, _ := o.CountFailed()
	fmt.Printf("failed=%d\n", failedCount)
	failedRows, _ := o.ListFailed(1000)
	for _, r := range failedRows {
		fmt.Printf("  failed %s seq=%d attempts=%d\n", r.EventID, r.Seq, r.Attempts)
	}
}

func requeueCmd(args []string) {
	fs := flag.NewFlagSet("requeue", flag.ExitOnError)
	dbp := fs.String("db", "agent.db", "db path")
	fs.Parse(args)
	o, err := outbox.Open(dbPath(*dbp))
	if err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	defer o.Close()
	n, err := o.RequeueFailed()
	if err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	fmt.Printf("requeued=%d\n", n)
}

type wireEvent struct {
	KeyID     string `json:"key_id"`
	Envelope  string `json:"envelope"`
	Signature string `json:"signature"`
}

type wireRequest struct {
	DeviceID string      `json:"device_id"`
	Events   []wireEvent `json:"events"`
}

func syncCmd(args []string) {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	dbp := fs.String("db", "agent.db", "db path")
	server := fs.String("server", "http://localhost:8080", "server url")
	batchSize := fs.Int("batch", 100, "batch size")
	fs.Parse(args)
	o, err := outbox.Open(dbPath(*dbp))
	if err != nil {
		fmt.Println("err", err)
		os.Exit(1)
	}
	defer o.Close()
	deviceID, _ := o.GetDeviceID()
	if deviceID == "" {
		fmt.Println("device not initialized")
		os.Exit(1)
	}
	if err := runSync(o, deviceID, *server, *batchSize); err != nil {
		fmt.Fprintln(os.Stderr, "sync error:", err)
		os.Exit(1)
	}
}

func runSync(o *outbox.Outbox, deviceID, server string, batchSize int) error {
	if batchSize <= 0 {
		batchSize = 100
	}
	backoff := time.Second
	failed := 0
	for {
		rows, err := o.ListPending(batchSize)
		if err != nil {
			return fmt.Errorf("list err: %w", err)
		}
		if len(rows) == 0 {
			fmt.Println("outbox empty")
			break
		}
		events := make([]wireEvent, 0, len(rows))
		validRows := make([]outbox.PendingRow, 0, len(rows))
		for _, r := range rows {
			envBytes, err := envelope.CanonicalBytesForWire(r.EnvelopeBytes)
			if err != nil {
				fmt.Printf("bad outbox envelope %s: %v\n", r.EventID, err)
				o.MarkFailed(r.EventID)
				failed++
				continue
			}
			jsonPart := envBytes[len(envelope.Prefix)+1:]
			env, err := envelope.Decode(jsonPart)
			if err != nil || env.KeyID == "" {
				fmt.Printf("bad outbox envelope %s: key_id missing\n", r.EventID)
				o.MarkFailed(r.EventID)
				failed++
				continue
			}
			events = append(events, wireEvent{
				KeyID:     env.KeyID,
				Envelope:  base64.StdEncoding.EncodeToString(envBytes),
				Signature: r.Signature,
			})
			validRows = append(validRows, r)
		}
		if len(events) == 0 {
			continue
		}
		body, err := json.Marshal(wireRequest{DeviceID: deviceID, Events: events})
		if err != nil {
			return fmt.Errorf("encode err: %w", err)
		}
		resp, err := httpClient.Post(server+"/v1/ingest", "application/json", bytes.NewReader(body))
		if err != nil {
			fmt.Println("network err:", err)
			sleepBackoff(&backoff)
			continue
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusRequestEntityTooLarge {
			if len(events) <= 1 {
				return fmt.Errorf("server returned 413 for a single event: %s", string(respBody))
			}
			newSize := len(events) / 2
			if newSize >= batchSize {
				newSize = batchSize - 1
			}
			if newSize < 1 {
				newSize = 1
			}
			batchSize = newSize
			fmt.Printf("server 413: reducing batch size to %d\n", batchSize)
			continue
		}
		if resp.StatusCode >= 500 {
			fmt.Printf("server %d: %s\n", resp.StatusCode, string(respBody))
			sleepBackoff(&backoff)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			// Request-level error such as 401 unknown_device, 404, 429, or 400.
			// Keep the events pending and stop so the operator can fix the cause.
			return fmt.Errorf("server returned %d: %s", resp.StatusCode, string(respBody))
		}
		var r struct {
			Results []struct {
				Index   int    `json:"index"`
				EventID string `json:"event_id"`
				Status  string `json:"status"`
				Reason  string `json:"reason"`
			} `json:"results"`
		}
		if err := json.Unmarshal(respBody, &r); err != nil {
			fmt.Println("bad response:", err)
			sleepBackoff(&backoff)
			continue
		}
		handled := make([]bool, len(validRows))
		retry := false
		for pos, res := range r.Results {
			idx := res.Index
			if idx < 0 || idx >= len(validRows) || handled[idx] {
				idx = pos
			}
			if idx < 0 || idx >= len(validRows) || handled[idx] {
				continue
			}
			handled[idx] = true
			row := validRows[idx]
			switch res.Status {
			case "accepted", "duplicate":
				if err := o.MarkDone(row.EventID); err != nil {
					return fmt.Errorf("mark done: %w", err)
				}
			case "rejected":
				if res.Reason == "db_insert_failed" {
					fmt.Printf("event %s db_insert_failed, will retry\n", row.EventID)
					retry = true
					continue
				}
				// The server rejected this specific event, so retrying it will not help.
				o.MarkFailed(row.EventID)
				failed++
				fmt.Printf("event %s rejected: %s %s\n", row.EventID, res.Status, res.Reason)
			default:
				fmt.Printf("event %s unknown status %q, will retry\n", row.EventID, res.Status)
				retry = true
			}
		}
		for i, ok := range handled {
			if !ok {
				fmt.Printf("event %s missing from server response, will retry\n", validRows[i].EventID)
				retry = true
			}
		}
		if retry {
			sleepBackoff(&backoff)
			continue
		}
		backoff = time.Second
	}
	if failed > 0 {
		return fmt.Errorf("sync finished with %d permanently failed events", failed)
	}
	return nil
}

func rotateKeyCmd(args []string) {
	fs := flag.NewFlagSet("rotate-key", flag.ExitOnError)
	dbp := fs.String("db", "agent.db", "db path")
	server := fs.String("server", "http://localhost:8080", "server url")
	token := fs.String("token", "", "operator bearer token")
	newKeyID := fs.String("key-id", "", "new key id (optional)")
	fs.Parse(args)
	if *token == "" {
		*token = os.Getenv("OPERATOR_TOKEN")
	}
	if *token == "" {
		fmt.Fprintln(os.Stderr, "token required (--token or OPERATOR_TOKEN)")
		os.Exit(1)
	}
	o, err := outbox.Open(dbPath(*dbp))
	if err != nil {
		fmt.Fprintln(os.Stderr, "err", err)
		os.Exit(1)
	}
	defer o.Close()
	deviceID, keyID, pubHex, err := runRotateKey(o, *server, *token, *newKeyID, httpClient)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rotate-key error:", err)
		os.Exit(1)
	}
	fmt.Printf("device_id=%s\nkey_id=%s\npublic_key=%s\n", deviceID, keyID, pubHex)
}

func runRotateKey(o *outbox.Outbox, server, token, newKeyID string, client *http.Client) (string, string, string, error) {
	if client == nil {
		client = httpClient
	}
	deviceID, err := o.GetDeviceID()
	if err != nil {
		return "", "", "", err
	}
	if deviceID == "" {
		return "", "", "", fmt.Errorf("device not initialized")
	}
	if newKeyID == "" {
		newKeyID = "k-" + time.Now().UTC().Format("20060102T150405Z") + "-" + uuid.New().String()[:8]
	}
	pub, priv, err := genKey()
	if err != nil {
		return "", "", "", err
	}
	pubHex := hex.EncodeToString(pub)
	body, err := json.Marshal(map[string]any{
		"key_id":     newKeyID,
		"public_key": pubHex,
		"status":     "active",
	})
	if err != nil {
		return "", "", "", err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(server, "/")+"/v1/admin/devices/"+deviceID+"/keys", bytes.NewReader(body))
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", err
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", "", fmt.Errorf("server returned %d: %s", resp.StatusCode, string(respBody))
	}
	// Update local signing key only after the server accepts the new public key.
	// Existing pending events in the outbox stay signed by their original key.
	if err := o.SetMeta("private_key", hex.EncodeToString(priv)); err != nil {
		return "", "", "", err
	}
	if err := o.SetMeta("key_id", newKeyID); err != nil {
		return "", "", "", err
	}
	return deviceID, newKeyID, pubHex, nil
}

func nextBackoffWithJitter(b *time.Duration) time.Duration {
	base := *b
	jitter := time.Duration(0)
	if maxJitter := int64(base / 2); maxJitter > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(maxJitter+1)); err == nil {
			jitter = time.Duration(n.Int64())
		}
	}
	*b *= 2
	if *b > 60*time.Second {
		*b = 60 * time.Second
	}
	return base + jitter
}

func sleepBackoff(b *time.Duration) {
	time.Sleep(nextBackoffWithJitter(b))
}
