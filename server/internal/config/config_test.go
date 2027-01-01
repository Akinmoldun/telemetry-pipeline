package config

import (
	"os"
	"testing"
)

func TestMissingDSN(t *testing.T) {
	os.Unsetenv("DATABASE_URL")
	os.Unsetenv("POSTGRES_DSN")
	if _, err := Load(); err == nil {
		t.Fatal("expected error")
	}
}

func TestDevInsecureRequiresNothing(t *testing.T) {
	os.Setenv("DATABASE_URL", "postgres://x")
	os.Setenv("DEV_INSECURE", "1")
	defer func() { os.Unsetenv("DEV_INSECURE"); os.Unsetenv("DATABASE_URL") }()
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !c.DevInsecure {
		t.Fatal("expected dev insecure")
	}
}

func TestNoTLSFailClosed(t *testing.T) {
	os.Setenv("DATABASE_URL", "postgres://x")
	os.Unsetenv("DEV_INSECURE")
	os.Unsetenv("TLS_CERT")
	os.Unsetenv("TLS_KEY")
	defer func() { os.Unsetenv("DATABASE_URL") }()
	if _, err := Load(); err == nil {
		t.Fatal("expected error")
	}
}
