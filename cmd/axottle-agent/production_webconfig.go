package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"
)

type webConfigResult struct {
	Service  string   `json:"service"`
	Path     string   `json:"path"`
	Content  string   `json:"content"`
	Revision string   `json:"revision"`
	Files    []string `json:"files,omitempty"`
	Valid    bool     `json:"valid"`
	Applied  bool     `json:"applied"`
	Output   string   `json:"output,omitempty"`
}

func inspectWebConfig(ctx context.Context, policy nativePolicy, raw json.RawMessage) (webConfigResult, error) {
	var q struct{ Service, Action, Path string }
	var r webConfigResult
	if !policy.manageNodePackages || strictTask(raw, &q) != nil {
		return r, errors.New("web server inspection requires a registered node and valid parameters")
	}
	if q.Action != "read" && q.Action != "inspect" {
		return r, errors.New("supported web server operations: read and inspect")
	}
	var cmd string
	var args []string
	switch q.Service {
	case "nginx.service":
		r.Path = "/etc/nginx/nginx.conf"
		cmd = "/usr/sbin/nginx"
		args = []string{"-t", "-c", r.Path}
	case "caddy.service":
		r.Path = "/etc/caddy/Caddyfile"
		cmd = "/usr/bin/caddy"
		args = []string{"validate", "--config", r.Path, "--adapter", "caddyfile"}
	default:
		return r, errors.New("unknown web service")
	}
	r.Service = q.Service
	if q.Path != "" && q.Path != r.Path {
		return r, errors.New("select the service's main configuration file")
	}
	if err := trustedSiteDir(filepath.Dir(r.Path)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			r.Output = "Конфигурация отсутствует на ноде."
			return r, nil
		}
		return r, err
	}
	f, err := os.OpenFile(r.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		r.Output = "Конфигурация отсутствует на ноде."
		return r, nil
	}
	if err != nil {
		return r, errors.New("cannot open the main configuration")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return r, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return r, errors.New("web configuration must be a regular administrator-owned file")
	}
	const maximum = 256 << 10
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || len(data) > maximum || !utf8.Valid(data) {
		return r, errors.New("invalid or oversized web server configuration")
	}
	r.Content = string(data)
	r.Files = []string{r.Path}
	r.Revision = fmt.Sprintf("%x", sha256.Sum256(data))
	if q.Action == "inspect" {
		_, r.Valid = nodeStatusCommand(ctx, cmd, args...)
		if r.Valid {
			r.Output = "Синтаксис корректен."
		} else if _, err := os.Stat(cmd); errors.Is(err, os.ErrNotExist) {
			r.Output = "Веб-сервер отсутствует на ноде."
		} else {
			r.Output = "Проверка синтаксиса завершилась ошибкой. Проверьте " + strings.TrimSuffix(q.Service, ".service") + " и его журнал."
		}
	}
	return r, nil
}
