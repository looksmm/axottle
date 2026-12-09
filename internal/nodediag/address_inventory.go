package nodediag

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func AddressInventoryNode(r *http.Request) string {
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v1/nodes/")
	node, action, found := strings.Cut(path, "/")
	if !ok || !found || !id.MatchString(node) {
		return ""
	}
	if r.Method == http.MethodGet && action == "network" ||
		r.Method == http.MethodPost && (action == "network/refresh" || action == "network/reconcile") {
		return node
	}
	return ""
}

type addressInventory struct {
	Node                 string `json:"node_id"`
	Availability, Status string
	Primary              netip.Addr `json:"primary_ip"`
	Checked              time.Time  `json:"checked_at"`
	Addresses            []struct {
		IP                        netip.Addr
		Source, Role              string
		Managed, Present, Standby *bool
	}
	Apply struct {
		Status, Reason string
		Desired        string `json:"desired_hash"`
		Applied        string `json:"applied_hash"`
		Version        *int
		Persistent     *bool
		Checked        time.Time `json:"checked_at"`
	}
}

// The legacy Engine can retain a failed comparison with a zero-version, empty
// address plan, even as the agent updates its inventory of provider addresses.
func (v addressInventory) confirmsEmptyPlan(node string) bool {
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	a := v.Apply
	if v.Node != node || v.Availability != "ready" || v.Status != "ok" || !v.Primary.IsValid() ||
		a.Status != "drift" || a.Reason != "Agent observed or desired address set differs from the reviewed plan" ||
		a.Version == nil || *a.Version != 0 || a.Persistent == nil || *a.Persistent ||
		a.Desired != emptyHash || a.Applied != emptyHash || a.Checked.IsZero() || v.Checked.Before(a.Checked) {
		return false
	}
	primaryPresent := false
	for _, addr := range v.Addresses {
		if !addr.IP.IsValid() || addr.Source != "observed" || addr.Managed == nil || *addr.Managed ||
			addr.Standby == nil || *addr.Standby || addr.Role != "none" || addr.Present == nil || !*addr.Present {
			return false
		}
		if addr.IP.Unmap() == v.Primary.Unmap() {
			primaryPresent = true
		}
	}
	return primaryPresent
}

func ProjectAddressInventory(node string, res *http.Response) error {
	const limit = 2 << 20
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	encoding := res.Header.Get("Content-Encoding")
	if res.StatusCode != http.StatusOK || kind != "application/json" || res.ContentLength > limit ||
		(encoding != "" && encoding != "identity") {
		return nil
	}
	body := res.Body
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	res.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), body), body}
	if err != nil {
		return err
	}
	if len(raw) > limit || !bytes.Contains(raw, []byte(`"drift"`)) {
		return nil
	}
	var view addressInventory
	if json.Unmarshal(raw, &view) != nil || !view.confirmsEmptyPlan(node) {
		return nil
	}

	// Use the same representation as a node that never had an address plan.
	// Keep the full inventory, including large integer route fields and future fields.
	var snapshot, apply map[string]json.RawMessage
	if err = json.Unmarshal(raw, &snapshot); err != nil {
		return err
	}
	if err = json.Unmarshal(snapshot["apply"], &apply); err != nil {
		return err
	}
	apply["status"] = json.RawMessage(`"applied"`)
	apply["desired_hash"] = json.RawMessage(`""`)
	apply["applied_hash"] = json.RawMessage(`""`)
	delete(apply, "reason")
	snapshot["apply"], err = json.Marshal(apply)
	if err != nil {
		return err
	}
	out, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	body.Close()
	res.Body = io.NopCloser(bytes.NewReader(out))
	res.ContentLength = int64(len(out))
	res.Header.Set("Content-Length", strconv.Itoa(len(out)))
	res.Header.Set("Cache-Control", "private, no-store")
	for _, k := range []string{"ETag", "Last-Modified", "Content-MD5", "Digest", "Accept-Ranges"} {
		res.Header.Del(k)
	}
	return nil
}
