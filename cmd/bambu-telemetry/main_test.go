package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNomadReaderUsesNewestRunningAllocation(t *testing.T) {
	t.Setenv("NOMAD_TOKEN", "test-operator-token")
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("X-Nomad-Token") != "test-operator-token" {
			t.Error("wrong auth or mutating method")
		}
		switch r.URL.Path {
		case "/v1/job/bambu-api/allocations":
			io.WriteString(w, `[{"ID":"stopped","ClientStatus":"complete","CreateIndex":99},{"ID":"new","ClientStatus":"running","CreateIndex":3},{"ID":"old","ClientStatus":"running","CreateIndex":1}]`)
		case "/v1/client/fs/logs/new":
			if r.URL.Query().Get("type") != "stdout" || r.URL.Query().Get("plain") != "true" || r.URL.Query().Get("task") != "server" {
				t.Error("wrong log source")
			}
			io.WriteString(w, "diagnostics snapshot")
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer hs.Close()
	body, err := nomadLogs(hs.URL, "bambu-api")
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	data, _ := io.ReadAll(body)
	if string(data) != "diagnostics snapshot" {
		t.Fatalf("wrong snapshot: %q", data)
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, hs.URL+"/private", 302) }))
	defer redirect.Close()
	if _, err := nomadLogs(redirect.URL, "bambu-api"); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatal("redirect was followed or hidden")
	}
}
