//go:build ignore

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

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

func canonicalBytes(e Envelope) []byte {
	b, _ := json.Marshal(e)
	out := append([]byte("telemetry-envelope-v1\x00"), b...)
	return out
}

func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func main() {
	server := getenv("SERVER_URL", "http://localhost:8080")
	token := getenv("OPERATOR_TOKEN", "tok")
	devices := 4
	eventsPerDevice := 200
	batchSize := 50
	if len(os.Args) > 1 {
		fmt.Sscanf(os.Args[1], "%d", &devices)
	}
	if len(os.Args) > 2 {
		fmt.Sscanf(os.Args[2], "%d", &eventsPerDevice)
	}
	if len(os.Args) > 3 {
		fmt.Sscanf(os.Args[3], "%d", &batchSize)
	}

	type dev struct {
		id   string
		priv ed25519.PrivateKey
	}
	devs := make([]dev, devices)
	for i := 0; i < devices; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Println("key err", err)
			os.Exit(1)
		}
		body := map[string]any{"key_id": "default", "public_key": hex.EncodeToString(pub)}
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", server+"/v1/admin/devices", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println("register err", err)
			os.Exit(1)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Printf("register status %d: %s\n", resp.StatusCode, string(raw))
			os.Exit(1)
		}
		var out map[string]any
		json.Unmarshal(raw, &out)
		if _, hasPrivate := out["private_key"]; hasPrivate {
			fmt.Println("server returned a private key")
			os.Exit(1)
		}
		id, _ := out["device_id"].(string)
		if id == "" {
			fmt.Println("register response missing device_id")
			os.Exit(1)
		}
		devs[i] = dev{id: id, priv: priv}
	}

	var accepted, rejected int64
	var latMu sync.Mutex
	var latencies []time.Duration
	start := time.Now()

	var wg sync.WaitGroup
	for _, d := range devs {
		wg.Add(1)
		go func(d dev) {
			defer wg.Done()
			seq := int64(1)
			for seq <= int64(eventsPerDevice) {
				n := batchSize
				if int(seq)+n-1 > eventsPerDevice {
					n = eventsPerDevice - int(seq) + 1
				}
				events := make([]map[string]any, 0, n)
				for i := 0; i < n; i++ {
					e := Envelope{
						Version:    1,
						EventID:    newUUID(),
						DeviceID:   d.id,
						KeyID:      "default",
						Seq:        seq + int64(i),
						RecordedAt: time.Now().UTC().Format(time.RFC3339),
						Type:       "load.test",
						Payload:    json.RawMessage(`{"v":1}`),
					}
					cb := canonicalBytes(e)
					sig := hex.EncodeToString(ed25519.Sign(d.priv, cb))
					events = append(events, map[string]any{
						"key_id":    e.KeyID,
						"envelope":  base64.StdEncoding.EncodeToString(cb),
						"signature": sig,
					})
				}
				body := map[string]any{"device_id": d.id, "events": events}
				b, _ := json.Marshal(body)
				reqStart := time.Now()
				resp, err := http.Post(server+"/v1/ingest", "application/json", bytes.NewReader(b))
				reqDur := time.Since(reqStart)
				if err != nil {
					fmt.Println("post err", err)
					return
				}
				latMu.Lock()
				latencies = append(latencies, reqDur)
				latMu.Unlock()
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					fmt.Printf("ingest status %d: %s\n", resp.StatusCode, string(raw))
					return
				}
				var r struct {
					Results []struct {
						Status string `json:"status"`
					} `json:"results"`
				}
				json.Unmarshal(raw, &r)
				for _, res := range r.Results {
					if res.Status == "accepted" || res.Status == "duplicate" {
						atomic.AddInt64(&accepted, 1)
					} else {
						atomic.AddInt64(&rejected, 1)
					}
				}
				seq += int64(n)
			}
		}(d)
	}
	wg.Wait()
	elapsed := time.Since(start)
	total := int64(devices * eventsPerDevice)
	p50, p99 := percentile(latencies, 0.50), percentile(latencies, 0.99)
	fmt.Printf("devices=%d events=%d accepted=%d rejected=%d elapsed=%s eps=%.0f p50=%s p99=%s\n",
		devices, total, accepted, rejected, elapsed, float64(total)/elapsed.Seconds(), p50, p99)
}

func percentile(durs []time.Duration, p float64) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	sorted := make([]time.Duration, len(durs))
	copy(sorted, durs)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := int(p*float64(len(sorted)-1) + 0.5)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func getenv(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
