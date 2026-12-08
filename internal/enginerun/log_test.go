package enginerun

import (
	"bytes"
	"strings"
	"testing"
)

func TestEngineLogKeepsOtherFailuresAndBoundsPartialLines(t *testing.T) {
	var out bytes.Buffer
	log := engineLog{out: &out}
	record := "{\"level\":\"WARN\",\"component\":\"abuse\",\"msg\":\"abuse: record traffic observation\",\"err\":\"context deadline exceeded\"}\n"
	for i := 0; i < 1000; i++ {
		_, _ = log.Write([]byte(record[:17]))
		_, _ = log.Write([]byte(record[17:]))
	}
	other := strings.Replace(record, "context deadline exceeded", "database unavailable", 1)
	large := strings.Repeat("x", 13000)
	_, _ = log.Write([]byte(other + large[:10000]))
	if len(log.partial) > 8192 {
		t.Fatal("unbounded line buffer")
	}
	_, _ = log.Write([]byte(large[10000:] + "\npartial"))
	log.finish()
	if strings.Count(out.String(), record) != 1 || !strings.Contains(out.String(), "\"additional_records\":999") || !strings.Contains(out.String(), other+large+"\n") || !strings.HasSuffix(out.String(), "partial") {
		t.Fatal("incorrect log aggregation")
	}
}
