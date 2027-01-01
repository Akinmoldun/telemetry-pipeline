package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	DatabaseURL    string
	ListenAddr     string
	TLSCert        string
	TLSKey         string
	OperatorToken  string
	DevInsecure    bool
	MaxBodyBytes   int64
	MaxBatch       int
	MaxPayload     int
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	IdleTimeout    time.Duration
	AnchorKeyFile  string
	AnchorLogFile  string
	AnchorInterval time.Duration
}

func Load() (Config, error) {
	c := Config{
		ListenAddr:     envOr("LISTEN_ADDR", ":8080"),
		MaxBodyBytes:   int64(envIntOr("MAX_BODY_BYTES", 4*1024*1024)),
		MaxBatch:       envIntOr("MAX_BATCH", 500),
		MaxPayload:     envIntOr("MAX_PAYLOAD", 64*1024),
		ReadTimeout:    15 * time.Second,
		WriteTimeout:   15 * time.Second,
		IdleTimeout:    60 * time.Second,
		AnchorKeyFile:  envOr("ANCHOR_KEY_FILE", "anchor.key"),
		AnchorLogFile:  envOr("ANCHOR_LOG_FILE", "anchors.jsonl"),
		AnchorInterval: envDurationOr("ANCHOR_INTERVAL", 30*time.Second),
	}
	c.DatabaseURL = os.Getenv("DATABASE_URL")
	if c.DatabaseURL == "" {
		c.DatabaseURL = os.Getenv("POSTGRES_DSN")
	}
	if c.DatabaseURL == "" {
		return c, errors.New("DATABASE_URL is required")
	}
	c.TLSCert = os.Getenv("TLS_CERT")
	c.TLSKey = os.Getenv("TLS_KEY")
	c.OperatorToken = os.Getenv("OPERATOR_TOKEN")
	c.DevInsecure = os.Getenv("DEV_INSECURE") == "1"

	if !c.DevInsecure {
		if c.TLSCert == "" || c.TLSKey == "" {
			return c, errors.New("TLS_CERT and TLS_KEY required unless DEV_INSECURE=1")
		}
	}
	if c.OperatorToken == "" {
		fmt.Println("warning: OPERATOR_TOKEN unset; admin endpoints disabled")
	}
	return c, nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envIntOr(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		n, err := strconv.Atoi(v)
		if err == nil {
			return n
		}
	}
	return d
}

func envDurationOr(k string, d time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if dur, err := time.ParseDuration(v); err == nil && dur > 0 {
			return dur
		}
	}
	return d
}
