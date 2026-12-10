package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallationKey(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	first, err := installationKey(a, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := installationKey(b, "")
	if err != nil || first == second {
		t.Fatal("installations must have distinct keys", err)
	}
	again, err := installationKey(a, "")
	if err != nil || first != again {
		t.Fatal("existing key changed", err)
	}
	if err := os.WriteFile(filepath.Join(a, "secret.key"), []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installationKey(a, ""); err == nil {
		t.Fatal("invalid key accepted")
	}
	if _, err := installationKey(a, legacyDevelopmentKey); err == nil {
		t.Fatal("shared key accepted")
	}
}
