package flowtools

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdjustNewNodeInstallRequestDisablesAutoWarpForRussianNodes(t *testing.T) {
	reqRU := httptest.NewRequest(http.MethodPost, "/api/v1/nodes", bytes.NewBufferString(`{"name":"RU-6","country_code":"RU","install_warp":true,"install_remnanode":true}`))
	if !AdjustNewNodeInstallRequest(reqRU) {
		t.Fatal("expected RU node payload to be adjusted")
	}
	raw, _ := io.ReadAll(reqRU.Body)
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["install_warp"] != false {
		t.Fatalf("expected install_warp=false for RU node, got %v", got["install_warp"])
	}
	if got["install_remnanode"] != true {
		t.Fatalf("other flags must be preserved, got %v", got)
	}

	// Foreign EU node must keep install_warp=true untouched.
	reqEU := httptest.NewRequest(http.MethodPost, "/api/v1/nodes", bytes.NewBufferString(`{"name":"DE-2","country_code":"DE","install_warp":true}`))
	if AdjustNewNodeInstallRequest(reqEU) {
		t.Fatal("foreign node payload must not be modified")
	}
	rawEU, _ := io.ReadAll(reqEU.Body)
	var gotEU map[string]any
	_ = json.Unmarshal(rawEU, &gotEU)
	if gotEU["install_warp"] != true {
		t.Fatalf("expected install_warp=true preserved for DE node, got %v", gotEU["install_warp"])
	}
}

func TestParseCertExpiresAtSupportsOpenSSLAndRFC3339(t *testing.T) {
	if tm, ok := parseCertExpiresAt("Mar 10 14:55:20 2027 GMT"); !ok || tm.Year() != 2027 || tm.Month() != 3 || tm.Day() != 10 {
		t.Fatalf("failed to parse OpenSSL cert timestamp: ok=%v tm=%v", ok, tm)
	}
	if tm, ok := parseCertExpiresAt("2027-03-10T14:55:20Z"); !ok || tm.Year() != 2027 {
		t.Fatalf("failed to parse RFC3339 cert timestamp: ok=%v tm=%v", ok, tm)
	}
	if _, ok := parseCertExpiresAt(""); ok {
		t.Fatal("empty timestamp should fail")
	}
}

func TestAgentTaskResultID(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/agent/v1/tasks/tk_abc123/result", nil)
	if id := AgentTaskResultID(r); id != "tk_abc123" {
		t.Fatalf("expected tk_abc123, got %q", id)
	}
	if id := AgentTaskResultID(httptest.NewRequest(http.MethodGet, "/agent/v1/tasks/tk_abc123/result", nil)); id != "" {
		t.Fatalf("GET must not match, got %q", id)
	}
}
