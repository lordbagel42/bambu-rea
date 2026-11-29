package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lordbagel42/bambu-rea/internal/api"
	"github.com/lordbagel42/bambu-rea/internal/telemetry"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloud"
	btelemetry "github.com/lordbagel42/bambu-rea/pkg/bambu/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

func TestLocalAndOTLPDiagnostics(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(map[bool]string{false: "local_only", true: "otlp_http"}[remote], func(t *testing.T) {
			const secret = "SECRET-CANARY-must-not-be-recorded"
			t.Setenv("BAMBU_TELEMETRY_STDOUT", "0")
			t.Setenv("OTEL_SDK_DISABLED", "")
			t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
			var mu sync.Mutex
			bodies := map[string][]byte{}
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				bodies[r.URL.Path] = append(bodies[r.URL.Path], b...)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/x-protobuf")
			}))
			defer receiver.Close()
			for _, s := range []string{"", "TRACES_", "METRICS_", "LOGS_"} {
				t.Setenv("OTEL_EXPORTER_OTLP_"+s+"ENDPOINT", "")
				t.Setenv("OTEL_EXPORTER_OTLP_"+s+"PROTOCOL", "http/protobuf")
			}
			// Headers alone must not enable exporting.
			t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization="+secret)
			if remote {
				t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", receiver.URL)
			}
			dir := t.TempDir()
			shutdown, err := telemetry.Setup(context.Background(), dir, "test-build")
			if err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			flush := func() {
				once.Do(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if err := shutdown(ctx); err != nil {
						t.Error(err)
					}
				})
			}
			t.Cleanup(flush)
			ctx, finish := btelemetry.Start(context.Background(), "test.request")
			root := trace.SpanContextFromContext(ctx)
			btelemetry.Event(ctx, "test.typed", attribute.Int("test.code", 17), attribute.Bool("test.flag", false), attribute.Float64("test.value", 1.25))
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("traceparent") != "" || r.Header.Get("baggage") != "" {
					t.Error("telemetry changed the upstream wire contract")
				}
				w.WriteHeader(400)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 400, "message": secret})
			}))
			defer upstream.Close()
			region := cloud.RegionIntl
			region.APIBaseURL = upstream.URL + "/v1/"
			client := cloud.New(region, cloud.WithToken(secret))
			var body []byte
			if err := client.Do(ctx, cloud.Request{Method: "POST", Path: "user-service/" + secret, Body: map[string]any{"token": secret}}, &body); err == nil {
				t.Fatal("expected upstream rejection")
			}
			finish(context.DeadlineExceeded)
			server := api.New(api.Config{Region: region, Logger: log.New(io.Discard, "", 0)})
			defer server.Close()
			rr := httptest.NewRecorder()
			request := httptest.NewRequest("GET", "/private/"+secret+"?ticket="+secret, nil)
			request.Header.Set("Authorization", "Bearer "+secret)
			request.Header.Set("traceparent", "00-11111111111111111111111111111111-2222222222222222-01")
			server.ServeHTTP(rr, request)
			if rr.Code != 404 {
				t.Fatalf("status=%d", rr.Code)
			}
			id := rr.Header().Get("X-Trace-ID")
			if _, err := trace.TraceIDFromHex(id); err != nil || id == "11111111111111111111111111111111" {
				t.Fatalf("bad server trace ID %q", id)
			}
			flush()
			records, err := telemetry.Query(dir, "", "", time.Time{}, 500)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(records)
			if bytes.Contains(encoded, []byte(secret)) {
				t.Fatal("secret leaked into local records")
			}
			seen := map[string]bool{}
			for _, r := range records {
				seen[r.Signal] = true
				if r.Signal == "log" && r.Name == "test.typed" && (r.Attributes["test.code"] != float64(17) || r.Attributes["test.flag"] != false || r.Attributes["test.value"] != 1.25) {
					t.Fatalf("log attribute types lost: %+v", r)
				}
				if r.Name == "cloud.call" && (r.TraceID != root.TraceID().String() || r.ParentID != root.SpanID().String() || r.Status != "Error" || r.Attributes["bambu.cloud.endpoint"] != "unknown" || r.Attributes["http.response.status_code"] != float64(400)) {
					t.Fatalf("cloud correlation/status lost: %+v", r)
				}
			}
			for _, s := range []string{"span", "log", "metric"} {
				if !seen[s] {
					t.Errorf("missing local %s", s)
				}
			}
			selected, err := telemetry.Query(dir, "span", root.TraceID().String(), time.Time{}, 500)
			if err != nil || len(selected) != 2 {
				t.Fatalf("trace query: %d %v", len(selected), err)
			}
			info, _ := os.Stat(filepath.Join(dir, "telemetry.jsonl"))
			if info.Mode().Perm() != 0600 {
				t.Errorf("archive permissions: %v", info.Mode())
			}
			mu.Lock()
			defer mu.Unlock()
			if !remote && len(bodies) != 0 {
				t.Fatal("exported without an endpoint")
			}
			if remote {
				for _, p := range []string{"/v1/traces", "/v1/logs", "/v1/metrics"} {
					if len(bodies[p]) == 0 {
						t.Errorf("missing OTLP %s", p)
					}
				}
				for _, b := range bodies {
					if bytes.Contains(b, []byte(secret)) {
						t.Fatal("secret leaked into OTLP payload")
					}
				}
			}
		})
	}
}

func TestQueryBoundsAndPartialRecords(t *testing.T) {
	var b strings.Builder
	b.WriteString("partial startup line\n")
	for i := 0; i < 7; i++ {
		raw, _ := json.Marshal(telemetry.Record{Time: time.Unix(int64(i+1), 0), Signal: "log", Name: "operation.completed", Value: i})
		b.Write(raw)
		b.WriteByte('\n')
	}
	b.WriteString(`{"time":`)
	got, err := telemetry.QueryReader(strings.NewReader(b.String()), "log", "", time.Unix(4, 0), 2)
	if err != nil || len(got) != 2 || got[0].Value != float64(5) || got[1].Value != float64(6) {
		t.Fatalf("bounded query: %+v %v", got, err)
	}
	for _, limit := range []int{0, 501} {
		if _, err := telemetry.QueryReader(strings.NewReader(""), "", "", time.Time{}, limit); err == nil {
			t.Errorf("accepted limit %d", limit)
		}
	}
}

func TestRejectsUnsafeResourceConfiguration(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "password=SECRET-CANARY")
	if _, err := telemetry.Setup(context.Background(), t.TempDir(), "test"); err == nil || strings.Contains(err.Error(), "SECRET-CANARY") {
		t.Fatal("unsafe resource configuration was not safely rejected")
	}
}

func TestStalledStdoutDoesNotStopArchiveOrShutdown(t *testing.T) {
	t.Setenv("BAMBU_TELEMETRY_STDOUT", "1")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
	for _, signal := range []string{"", "TRACES_", "LOGS_", "METRICS_"} {
		t.Setenv("OTEL_EXPORTER_OTLP_"+signal+"ENDPOINT", "")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	stdout := os.Stdout
	os.Stdout = w
	dir := t.TempDir()
	shutdown, err := telemetry.Setup(context.Background(), dir, "blocked-stdout")
	os.Stdout = stdout
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3000; i++ {
		btelemetry.Event(context.Background(), "test.stdout", attribute.Int("test.index", i))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { _ = shutdown(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked on stdout")
	}
	records, err := telemetry.Query(dir, "log", "", time.Time{}, 500)
	if err != nil || len(records) != 500 || records[len(records)-1].Attributes["test.index"] != float64(2999) {
		t.Fatalf("local persistence stopped: records=%d err=%v", len(records), err)
	}
}
