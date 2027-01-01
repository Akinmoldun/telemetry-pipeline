package anchor

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const Version = 1
const messagePrefix = "telemetry-anchor-v1\x00"

// Anchor is a signed record of a device's chain head. It is stored outside
// the database so deleting or rewriting the database can be detected.
type Anchor struct {
	Version   int       `json:"version"`
	DeviceID  string    `json:"device_id"`
	ServerSeq int64     `json:"server_seq"`
	Count     int64     `json:"count"`
	Hash      string    `json:"hash"`
	SignedAt  time.Time `json:"signed_at"`
	Signature string    `json:"signature"`
}

type Store struct {
	mu      sync.Mutex
	key     ed25519.PrivateKey
	pub     ed25519.PublicKey
	logPath string
	latest  map[string]Anchor
	history map[string][]Anchor
}

func anchorMessage(deviceID string, serverSeq, count int64, hashHex string) []byte {
	return []byte(messagePrefix + deviceID + "|" + strconv.FormatInt(serverSeq, 10) + "|" + strconv.FormatInt(count, 10) + "|" + hashHex)
}

// Open loads the anchor signing key and the append-only anchor log.
func Open(keyPath, logPath string) (*Store, error) {
	if keyPath == "" || logPath == "" {
		return nil, errors.New("anchor key path and anchor log path are required")
	}
	var priv ed25519.PrivateKey
	if b, err := os.ReadFile(keyPath); err == nil {
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("bad anchor key file %s", keyPath)
		}
		priv = ed25519.PrivateKey(raw)
	} else if errors.Is(err, os.ErrNotExist) {
		_, p, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if dir := filepath.Dir(keyPath); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return nil, err
			}
		}
		if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(p)+"\n"), 0600); err != nil {
			return nil, err
		}
		priv = p
	} else {
		return nil, err
	}

	s := &Store{
		key:     priv,
		pub:     priv.Public().(ed25519.PublicKey),
		logPath: logPath,
		latest:  make(map[string]Anchor),
		history: make(map[string][]Anchor),
	}
	f, err := os.Open(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lineNo++
		var a Anchor
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			return nil, fmt.Errorf("anchor log line %d: %w", lineNo, err)
		}
		if !s.Verify(a) {
			return nil, fmt.Errorf("anchor log line %d: invalid signature", lineNo)
		}
		s.latest[a.DeviceID] = a
		s.history[a.DeviceID] = append(s.history[a.DeviceID], a)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Sign(deviceID string, serverSeq, count int64, hash []byte) (Anchor, error) {
	if deviceID == "" || len(hash) == 0 {
		return Anchor{}, errors.New("device id and hash are required")
	}
	hashHex := hex.EncodeToString(hash)

	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.latest[deviceID]; ok {
		if serverSeq < prev.ServerSeq || count < prev.Count {
			return Anchor{}, fmt.Errorf("refusing to sign shorter chain for device %s: new seq=%d count=%d, previous seq=%d count=%d", deviceID, serverSeq, count, prev.ServerSeq, prev.Count)
		}
		if serverSeq == prev.ServerSeq {
			if count != prev.Count || hashHex != prev.Hash {
				return Anchor{}, fmt.Errorf("refusing to sign changed chain at seq %d for device %s", serverSeq, deviceID)
			}
		} else if count <= prev.Count {
			return Anchor{}, fmt.Errorf("refusing to sign chain for device %s: seq grew but count did not (previous count=%d new count=%d)", deviceID, prev.Count, count)
		}
	}

	a := Anchor{
		Version:   Version,
		DeviceID:  deviceID,
		ServerSeq: serverSeq,
		Count:     count,
		Hash:      hashHex,
		SignedAt:  time.Now().UTC(),
	}
	a.Signature = hex.EncodeToString(ed25519.Sign(s.key, anchorMessage(deviceID, serverSeq, count, hashHex)))
	line, err := json.Marshal(a)
	if err != nil {
		return Anchor{}, err
	}

	if dir := filepath.Dir(s.logPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return Anchor{}, err
		}
	}
	f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return Anchor{}, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return Anchor{}, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return Anchor{}, err
	}
	if err := f.Close(); err != nil {
		return Anchor{}, err
	}
	s.latest[deviceID] = a
	s.history[deviceID] = append(s.history[deviceID], a)
	return a, nil
}

func (s *Store) Latest(deviceID string) (Anchor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.latest[deviceID]
	return a, ok
}

// History returns every anchor for a device, in log order.
func (s *Store) History(deviceID string) []Anchor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Anchor(nil), s.history[deviceID]...)
}

// Devices returns every device id that has at least one anchor.
func (s *Store) Devices() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.latest))
	for id := range s.latest {
		out = append(out, id)
	}
	return out
}

func (s *Store) Verify(a Anchor) bool {
	if a.Version != Version || a.DeviceID == "" {
		return false
	}
	hashBytes, err := hex.DecodeString(a.Hash)
	if err != nil || len(hashBytes) != 32 {
		return false
	}
	sig, err := hex.DecodeString(a.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(s.pub, anchorMessage(a.DeviceID, a.ServerSeq, a.Count, a.Hash), sig)
}
