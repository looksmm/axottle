package enginerun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// Keep the first warning and count subsequent failures of the same expired
// statistics batch. Unrelated records, partial lines and long lines pass through.
type engineLog struct {
	mu       sync.Mutex
	out      io.Writer
	partial  []byte
	longLine bool
	timer    *time.Timer
	repeated int
}

var observationMessage = []byte("abuse: record traffic observation")

func (l *engineLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	size := len(p)
	if size > 0 && len(l.partial) == 0 && !l.longLine && p[size-1] == '\n' && !bytes.Contains(p, observationMessage) {
		return l.out.Write(p)
	}
	for len(p) > 0 {
		n := bytes.IndexByte(p, '\n')
		complete := n >= 0
		if complete {
			n++
		} else {
			n = len(p)
		}
		part := p[:n]
		p = p[n:]
		if l.longLine || len(l.partial)+len(part) > 8192 {
			if len(l.partial) > 0 {
				if _, err := l.out.Write(l.partial); err != nil {
					return 0, err
				}
				l.partial = nil
			}
			if _, err := l.out.Write(part); err != nil {
				return 0, err
			}
			l.longLine = !complete
			continue
		}
		if !complete {
			l.partial = append(l.partial, part...)
			continue
		}
		if len(l.partial) > 0 {
			part = append(l.partial, part...)
			l.partial = nil
		}
		if l.redundant(part) {
			continue
		}
		if _, err := l.out.Write(part); err != nil {
			return 0, err
		}
	}
	return size, nil
}
func (l *engineLog) redundant(line []byte) bool {
	if !bytes.Contains(line, observationMessage) || !bytes.Contains(line, []byte("context deadline exceeded")) {
		return false
	}
	var record struct{ Msg, Err, Level, Component string }
	if json.Unmarshal(line, &record) != nil || record.Msg != string(observationMessage) || record.Err != "context deadline exceeded" || record.Level != "WARN" || record.Component != "abuse" {
		return false
	}
	if l.timer != nil {
		l.repeated++
		return true
	}
	l.timer = time.AfterFunc(15*time.Second, func() { l.mu.Lock(); defer l.mu.Unlock(); l.summary() })
	return false
}
func (l *engineLog) summary() {
	if l.repeated > 0 {
		fmt.Fprintf(l.out, "{\"level\":\"WARN\",\"msg\":\"abuse: repeated traffic observation deadline\",\"additional_records\":%d}\n", l.repeated)
	}
	l.repeated = 0
	l.timer = nil
}
func (l *engineLog) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.timer != nil {
		l.timer.Stop()
	}
	l.summary()
	if len(l.partial) > 0 {
		_, _ = l.out.Write(l.partial)
		l.partial = nil
	}
}
