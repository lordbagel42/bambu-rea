package api

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloud"
)

func TestTelemetryPreservesStreamingWriter(t *testing.T) {
	s := New(Config{Region: cloud.RegionIntl})
	defer s.Close()
	release := make(chan struct{})
	defer close(release)
	s.mux.HandleFunc("GET /test-stream", func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	hs := httptest.NewServer(s)
	defer hs.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get(hs.URL + "/test-stream")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	line, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil || line != "data: first\n" {
		t.Fatalf("stream did not flush: %q %v", line, err)
	}
}

func TestCloudPassthroughPreservesLargeIDs(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body any
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		json.NewEncoder(w).Encode(body)
	}))
	defer upstream.Close()
	region := cloud.RegionIntl
	region.APIBaseURL = upstream.URL + "/"
	s := New(Config{Region: region})
	defer s.Close()
	r := httptest.NewRequest("POST", "/v1/cloud/user-service/test", strings.NewReader(`{"profileId":9007199254740993,"designId":9223372036854775807,"nested":[9007199254740995]}`))
	r.Header.Set("Authorization", "Bearer "+fakeJWT("42"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	for _, id := range []string{"9007199254740993", "9223372036854775807", "9007199254740995"} {
		if !strings.Contains(w.Body.String(), id) {
			t.Errorf("ID %s rounded: %s", id, w.Body.String())
		}
	}
}
