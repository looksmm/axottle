package flowtools

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBindingsOverlapAndPreserveEachTarget(t *testing.T) {
	targets := []localSelection{{Node: "west", Block: "first"}, {Node: "east", Block: "second"}, {Node: "west", Block: "third"}}
	reached := make(chan string, 3)
	release := make(chan struct{})
	done := make(chan []int, 1)
	reader := func(r *http.Request, path string, out any) int {
		parts := strings.Split(path, "/")
		node := parts[4]
		if len(parts) == 5 {
			reached <- node
			<-release
			if node == "east" {
				return 403
			}
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"id":%q,"name":"West"}`, node)), out); err != nil {
				panic(err)
			}
		} else if err := json.Unmarshal([]byte(`{"agent":{"id":"agent","node_id":"west"}}`), out); err != nil {
			panic(err)
		}
		return 200
	}
	go func() {
		done <- new(LocalReality).bindRealityAgents(httptest.NewRequest("GET", "/", nil), reader, targets, nil)
	}()
	seen := map[string]bool{}
	for range 2 {
		select {
		case node := <-reached:
			seen[node] = true
		case <-time.After(time.Second):
			close(release)
			t.Fatal("independent nodes did not overlap")
		}
	}
	close(release)
	codes := <-done
	if !seen["west"] || !seen["east"] || len(reached) != 0 || codes[0] != 200 || codes[1] != 403 || codes[2] != 200 || targets[0].Agent != "agent" || targets[1].Agent != "" || targets[2].Agent != "agent" || targets[2].Block != "third" {
		t.Fatal(codes, targets, seen)
	}
}

func TestDirectoryNameStillRequiresNativeAgentBinding(t *testing.T) {
	next := localSelection{Node: "n"}
	for _, code := range []int{403, 200} {
		read := func(_ *http.Request, path string, out any) int {
			if path != "/api/v1/nodes/n/agent" {
				t.Fatal(path)
			}
			json.Unmarshal([]byte(`{"agent":{"id":"a","node_id":"n"}}`), out)
			return code
		}
		if got := bindRealityAgent(httptest.NewRequest("GET", "/", nil), read, &next, map[string]string{"n": "Name"}); got != code {
			t.Fatal(got)
		}
		if code == 403 && next.Agent != "" || code == 200 && (next.Agent != "a" || next.Name != "Name") {
			t.Fatal(next)
		}
	}
}

func TestPoolRevisionsAreReadOnceAndInParallel(t *testing.T) {
	entered := make(chan string, 3)
	release := make(chan struct{})
	done := make(chan error, 1)
	reader := func(_ *http.Request, path string, out any) int {
		var raw string
		if strings.HasSuffix(path, "/graph") {
			raw = `{"id":"g","bundle_id":"f","version_id":"v","updated_at":"ts","blocks":[{"data":{"node_group_id":"first"}},{"data":{"node_group_id":"second"}},{"data":{"node_group_id":"first"}}]}`
		} else {
			id := strings.TrimPrefix(path, "/api/v1/node-groups/")
			entered <- id
			<-release
			if id == "second" {
				return 403
			}
			raw = fmt.Sprintf(`{"id":%q,"revision":"1"}`, id)
		}
		if err := json.Unmarshal([]byte(raw), out); err != nil {
			panic(err)
		}
		return 200
	}
	go func() {
		_, err := readGraphScope(httptest.NewRequest("GET", "/", nil), reader, "f", "v")
		done <- err
	}()
	nodes := map[string]bool{}
	for range 2 {
		select {
		case id := <-entered:
			nodes[id] = true
		case <-time.After(time.Second):
			close(release)
			t.Fatal("independent pools were read serially")
		}
	}
	close(release)
	err := <-done
	if err == nil || !strings.Contains(err.Error(), "second") || !nodes["first"] || !nodes["second"] || len(entered) != 0 {
		t.Fatal(err, nodes)
	}
}
