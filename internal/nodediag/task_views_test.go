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

func TestNodeInstallSecretStaysOutOfReceiptsAndHistory(t *testing.T) {
	const task = `{"kind":"remnanode.install","payload":{"node_port":3000,"secret_key":"test-install-value"}}`
	const path = "/api/v1/nodes/test/agent/tasks"
	for _, tc := range []struct {
		method, endpoint, body string
		code                   int
	}{
		{"GET", path, `{"tasks":[` + task + `]}`, 200},
		{"GET", path + "/one", task, 200},
		{"POST", path, task, 201},
		{"POST", path + "/sync", task, 200},
	} {
		req, err := http.NewRequest(tc.method, tc.endpoint, nil)
		if err != nil || !TaskView(req) {
			t.Fatalf("unfiltered task endpoint %s %s", tc.method, tc.endpoint)
		}
		r := &http.Response{StatusCode: tc.code, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.body))}
		if err := TaskHistory(r); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(got) != strings.Replace(tc.body, `,"secret_key":"test-install-value"`, "", 1) {
			t.Fatal("incorrect receipt projection")
		}
	}
	lease, _ := http.NewRequest("GET", "/agent/v1/tasks/poll", nil)
	if TaskView(lease) {
		t.Fatal("node must still receive its install inputs")
	}
}
