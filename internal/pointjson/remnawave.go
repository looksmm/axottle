// Package pointjson manages the client subscription template of a published Flow host.
package pointjson

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var uuid = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)

type problem struct {
	code int
	msg  string
}

func (e problem) Error() string       { return e.msg }
func fail(code int, msg string) error { return problem{code, msg} }

type upstreamResponseError struct {
	status    int
	operation string
}

func (e upstreamResponseError) Error() string {
	return fmt.Sprintf("Remnawave вернул HTTP %d при обращении к %s.", e.status, e.operation)
}
func (e upstreamResponseError) Unwrap() error { return problem{502, e.Error()} }
func updateRejected(err error) bool {
	var e upstreamResponseError
	if !errors.As(err, &e) {
		return false
	}
	switch e.status {
	case 400, 401, 403, 404, 409, 422:
		return true
	}
	return false
}

type upstream struct{ base, token string }

// The response is decoded before its bounded input buffer goes out of scope.
type responseField []byte

func (f *responseField) UnmarshalJSON(data []byte) error {
	*f = data
	return nil
}

var client = &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func isLoopbackOrigin(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a upstream) call(ctx context.Context, method, path string, payload, result any) error {
	u, err := url.Parse(a.base)
	if err != nil || (u.Scheme != "https" && !isLoopbackOrigin(u)) || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || a.token == "" {
		return fail(503, "Проверьте HTTPS-подключение Remnawave в проекте.")
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/api") + "/api" + path
	var body []byte
	if payload != nil {
		if body, err = json.Marshal(payload); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		return fail(502, "Remnawave не ответил. Обновите состояние точки перед повтором.")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return upstreamResponseError{res.StatusCode, strings.Split(strings.TrimPrefix(path, "/"), "/")[0]}
	}
	if result == nil {
		return nil
	}
	const max = 16 << 20
	if res.ContentLength > max {
		return fail(502, "Не удалось прочитать ответ Remnawave.")
	}
	var buf bytes.Buffer
	if res.ContentLength > 0 {
		buf.Grow(int(res.ContentLength) + bytes.MinRead)
	}
	n, err := buf.ReadFrom(io.LimitReader(res.Body, max+1))
	if err != nil || n > max {
		return fail(502, "Не удалось прочитать ответ Remnawave.")
	}
	var env struct{ Response responseField }
	if json.Unmarshal(buf.Bytes(), &env) != nil || len(env.Response) == 0 || json.Unmarshal(env.Response, result) != nil {
		return fail(502, "Неизвестный формат ответа Remnawave.")
	}
	return nil
}

type templateLabel struct {
	ID   string `json:"uuid"`
	Name string `json:"name"`
	Type string `json:"templateType"`
}
type template struct {
	ID       string          `json:"uuid"`
	Name     string          `json:"name"`
	Type     string          `json:"templateType"`
	Document json.RawMessage `json:"templateJson,omitempty"`
}
type host struct {
	ID       string `json:"uuid"`
	Name     string `json:"remark"`
	Template string `json:"xrayJsonTemplateUuid"`
	Hidden   bool   `json:"isHidden"`
}

func (a upstream) templates(ctx context.Context) ([]template, error) {
	var r struct{ Templates []templateLabel }
	err := a.call(ctx, "GET", "/subscription-templates", nil, &r)
	if err != nil {
		return nil, err
	}
	var out []template
	for _, t := range r.Templates {
		if t.Type == "XRAY_JSON" && uuid.MatchString(t.ID) {
			out = append(out, template{ID: t.ID, Name: t.Name, Type: t.Type})
		}
	}
	if len(out) == 0 {
		return nil, fail(409, "В Remnawave нет шаблонов Xray JSON.")
	}
	return out, nil
}
func (a upstream) template(ctx context.Context, id string) (template, error) {
	var t template
	if !uuid.MatchString(id) {
		return t, fail(400, "Некорректный UUID шаблона.")
	}
	if err := a.call(ctx, "GET", "/subscription-templates/"+id, nil, &t); err != nil {
		return t, err
	}
	if t.ID != id || t.Type != "XRAY_JSON" {
		return t, fail(409, "Выбранный шаблон не относится к Xray JSON.")
	}
	return t, nil
}
func (a upstream) host(ctx context.Context, id string) (host, error) {
	var h host
	if !uuid.MatchString(id) {
		return h, fail(400, "Некорректный UUID точки.")
	}
	if err := a.call(ctx, "GET", "/hosts/"+id, nil, &h); err != nil {
		return h, err
	}
	if h.ID != id || h.Hidden {
		return h, fail(409, "Точка скрыта или была пересоздана. Обновите список.")
	}
	return h, nil
}
func (a upstream) bind(ctx context.Context, id, target string) error {
	h, err := a.host(ctx, id)
	if err != nil {
		return err
	}
	if h.Template == target {
		return nil
	}
	var value any
	if target != "" {
		if _, err = a.template(ctx, target); err != nil {
			return err
		}
		value = target
	}
	if err = a.call(ctx, "PATCH", "/hosts", map[string]any{"uuid": id, "xrayJsonTemplateUuid": value}, nil); err != nil {
		return err
	}
	h, err = a.host(ctx, id)
	if err != nil {
		return err
	}
	if h.Template != target {
		return fail(409, "Remnawave не подтвердил привязку шаблона.")
	}
	return nil
}
func canonical(doc json.RawMessage) ([]byte, error) {
	var v map[string]any
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if !json.Valid(doc) || dec.Decode(&v) != nil || v == nil {
		return nil, errors.New("Ожидается объект JSON конфигурации Xray.")
	}
	return json.Marshal(v)
}
