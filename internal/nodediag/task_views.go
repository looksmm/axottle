package nodediag

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

// Project node task receipts and history before returning them to panel users.
// Node leases use their own authenticated endpoint and retain the install inputs.
func TaskView(r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/v1/nodes/") {
		return false
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/"), "/")
	if len(p) < 3 || !id.MatchString(p[0]) || p[1] != "agent" || p[2] != "tasks" {
		return false
	}
	return r.Method == "GET" && (len(p) == 3 || len(p) == 4 && id.MatchString(p[3])) || r.Method == "POST" && (len(p) == 3 || len(p) == 4 && p[3] == "sync")
}
func TaskHistory(res *http.Response) error {
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode < 200 || res.StatusCode >= 300 || res.StatusCode == http.StatusNoContent || kind != "application/json" {
		return nil
	}
	if enc := res.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return errors.New("unexpected encoding on task history")
	}
	original := res.Body
	rd, wr := io.Pipe()
	res.Body = rd
	res.ContentLength = -1
	for _, h := range []string{"Content-Length", "ETag", "Content-MD5", "Digest", "Accept-Ranges"} {
		res.Header.Del(h)
	}
	res.Header.Set("Cache-Control", "no-store")
	go func() {
		defer original.Close()
		buf := bufio.NewWriter(wr)
		dec := json.NewDecoder(original)
		dec.UseNumber()
		err := copyTaskValue(dec, buf, false, false, 0)
		if err == nil {
			_, e := dec.Token()
			if e != io.EOF {
				err = errors.New("invalid trailing task data")
			}
		}
		if err == nil {
			err = buf.Flush()
		}
		wr.CloseWithError(err)
	}()
	return nil
}
func copyTaskValue(d *json.Decoder, w *bufio.Writer, ownerList, owner bool, depth int) error {
	if depth > 256 {
		return errors.New("invalid task nesting")
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	delim, ok := t.(json.Delim)
	if !ok {
		b, e := json.Marshal(t)
		if e == nil {
			_, e = w.Write(b)
		}
		return e
	}
	if delim != '{' && delim != '[' {
		return errors.New("invalid task container")
	}
	if e = w.WriteByte(byte(delim)); e != nil {
		return e
	}
	first := true
	for d.More() {
		key := ""
		if delim == '{' {
			k, e := d.Token()
			if e != nil {
				return e
			}
			key, ok = k.(string)
			if !ok {
				return errors.New("invalid task field")
			}
			if key == "secret_key" || owner && key == "cmdline" {
				var ignored json.RawMessage
				if e = d.Decode(&ignored); e != nil {
					return e
				}
				continue
			}
		}
		if !first {
			if e = w.WriteByte(','); e != nil {
				return e
			}
		}
		first = false
		if delim == '{' {
			b, _ := json.Marshal(key)
			if _, e = w.Write(b); e != nil {
				return e
			}
			if e = w.WriteByte(':'); e != nil {
				return e
			}
		}
		if e = copyTaskValue(d, w, key == "owners", ownerList && delim == '[', depth+1); e != nil {
			return e
		}
	}
	end, e := d.Token()
	if e != nil {
		return e
	}
	if delim == '[' && end == json.Delim(']') {
		return w.WriteByte(']')
	}
	if delim == '{' && end == json.Delim('}') {
		return w.WriteByte('}')
	}
	return errors.New("invalid task delimiter")
}
