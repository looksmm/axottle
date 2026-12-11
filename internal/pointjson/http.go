package pointjson

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func (s *Service) Serve(w http.ResponseWriter, r *http.Request, project, flow, id string, connectionAccess func(string) int, groupName func(string) string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	sendError := func(err error) {
		p := problem{503, "Не удалось прочитать состояние редактора на сервере панели."}
		var typed problem
		if errors.As(err, &typed) {
			p = typed
		}
		w.WriteHeader(p.code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": p.msg})
	}
	if s == nil {
		sendError(fail(503, "Для редактора требуется подключение панели к базе Engine."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
	defer cancel()
	if err := s.init(ctx); err != nil {
		sendError(err)
		return
	}
	list, err := s.points(ctx, s.db, project, flow)
	if err != nil {
		sendError(err)
		return
	}
	if id == "" && r.Method == "GET" {
		_ = json.NewEncoder(w).Encode(map[string]any{"points": list})
		return
	}
	var p point
	for _, candidate := range list {
		if candidate.ID == id {
			p = candidate
			break
		}
	}
	if p.ID == "" {
		sendError(fail(404, "Эта точка отсутствует в активной версии Flow."))
		return
	}
	if code := connectionAccess(p.conn); code != 200 {
		sendError(fail(code, "Нет доступа к подключению Remnawave."))
		return
	}
	if r.Method == "GET" && r.URL.Query().Get("choices") == "hosts" {
		choices, err := s.choices(ctx, p)
		if err != nil {
			sendError(err)
			return
		}
		groups, err := s.transit(ctx, p, choices, groupName)
		if err != nil {
			sendError(err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"hosts": choices, "groups": groups})
		return
	}
	if r.Method == "PUT" {
		var ch change
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
		dec.DisallowUnknownFields()
		if dec.Decode(&ch) != nil || dec.Decode(&struct{}{}) != io.EOF {
			sendError(fail(400, "Проверьте JSON запроса. Максимальный размер — 2 МиБ."))
			return
		}
		if err = s.update(ctx, p, ch); err != nil {
			sendError(err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"saved": true})
		return
	}
	v, err := p.load(ctx, s.db)
	if err != nil {
		sendError(err)
		return
	}
	var ed editor
	if r.URL.Query().Get("summary") == "1" {
		ed, err = summary(ctx, p, v)
	} else {
		ed, err = view(ctx, p, v, r.URL.Query().Get("template"))
	}
	if err != nil {
		sendError(err)
		return
	}
	_ = json.NewEncoder(w).Encode(ed)
}
