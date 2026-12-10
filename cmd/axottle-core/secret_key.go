package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const legacyDevelopmentKey = "dev-secret-change-me-in-production"

// The first complete key linked into the data directory wins concurrent starts.
func installationKey(dir, configured string) (string, error) {
	if configured != "" {
		if configured == legacyDevelopmentKey || len(configured) < 32 {
			return "", errors.New("set AXOTTLE_SECRET_KEY to a private key of at least 32 bytes or unset it to use the installation key file")
		}
		return configured, nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	name := filepath.Join(dir, "secret.key")
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		f, err := os.CreateTemp(dir, ".secret-key-")
		if err != nil {
			return "", err
		}
		defer os.Remove(f.Name())
		var key [32]byte
		if _, err = rand.Read(key[:]); err == nil {
			_, err = f.WriteString(hex.EncodeToString(key[:]) + "\n")
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return "", err
		}
		if closeErr != nil {
			return "", closeErr
		}
		if err = os.Link(f.Name(), name); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		info, err = os.Lstat(name)
		if err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("%s must be a private regular file", name)
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(raw))
	b, err := hex.DecodeString(value)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid installation secret.key; restore the original key file")
	}
	return value, nil
}
