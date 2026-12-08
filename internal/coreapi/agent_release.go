package coreapi

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/looksmm/axottle/packaging/fork"
)

var sourceLabel = regexp.MustCompile("^source-[0-9a-f]{12}$")

type agentRelease struct {
	version string
	dir     string
	files   map[string]bool
}

func openReleaseFile(path string, limit int64) (*os.File, os.FileInfo, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		file.Close()
		return nil, nil, errors.New("invalid agent release file")
	}
	return file, info, nil
}

func readReleaseFile(path string, limit int64) ([]byte, error) {
	f, _, err := openReleaseFile(path, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("oversized agent release file")
	}
	return data, err
}

func loadAgentRelease(dir, label, publicKey string) (*agentRelease, error) {
	if !sourceLabel.MatchString(label) {
		return nil, nil
	}
	manifest, err := readReleaseFile(filepath.Join(dir, "SHA256SUMS"), 16384)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sig, err := readReleaseFile(filepath.Join(dir, "SHA256SUMS.sig"), 1024)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(publicKey))
	if block == nil {
		return nil, errors.New("invalid agent release key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PublicKey)
	sum := sha256.Sum256(manifest)
	if !ok || rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return nil, errors.New("invalid agent release signature")
	}
	release := &agentRelease{version: label, dir: dir, files: map[string]bool{"SHA256SUMS": true, "SHA256SUMS.sig": true}}
	for _, arch := range []string{"amd64", "arm64"} {
		name := "axottle-" + label + "-agent-linux-" + arch
		checksum := ""
		for _, line := range strings.Split(string(manifest), "\n") {
			digest, file, ok := strings.Cut(line, "  ")
			if ok && file == name {
				if checksum != "" || len(digest) != 64 {
					return nil, errors.New("invalid agent checksum entry")
				}
				checksum = digest
			}
		}
		if checksum == "" {
			continue
		}
		f, _, err := openReleaseFile(filepath.Join(dir, name), 64<<20)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, (64<<20)+1))
		f.Close()
		if err != nil || n < 1 || n > 64<<20 || hex.EncodeToString(h.Sum(nil)) != checksum {
			return nil, fmt.Errorf("agent checksum mismatch for %s", arch)
		}
		release.files[name] = true
	}
	if len(release.files) == 2 {
		return nil, nil
	}
	return release, nil
}

func (s *Server) availableAgent(arch string) string {
	if s.agentRelease != nil && s.agentRelease.files["axottle-"+s.agentRelease.version+"-agent-linux-"+arch] {
		return s.agentRelease.version
	}
	return ""
}

func (s *Server) agentAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("asset")
	if s.agentRelease == nil || r.PathValue("version") != s.agentRelease.version || !s.agentRelease.files[name] {
		http.NotFound(w, r)
		return
	}
	f, info, err := openReleaseFile(filepath.Join(s.agentRelease.dir, name), 64<<20)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func agentReleaseAt(dataDir, label string) (*agentRelease, error) {
	return loadAgentRelease(filepath.Join(dataDir, "agent-releases", label), label, fork.PublicKey)
}
