package nodediag

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHistoryHidesOnlyOwnerCommandLine(t *testing.T) {
	raw := `{"tasks":[{"result":{"targets":[{"owners":[{"pid":60,"cmdline":"private argument"}]}]}}],"note":"normal","other":{"cmdline":"example"}}`
	r := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(raw))}
	if err := TaskHistory(r); err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil || string(b) != strings.Replace(raw, `,"cmdline":"private argument"`, "", 1) {
		t.Fatal(err, string(b))
	}
}
