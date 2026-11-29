// bambu-telemetry reads the operator-only local OTel archive, without contacting
// Bambu or changing a printer. Run inside the Nomad allocation or against a copy.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/lordbagel42/bambu-rea/internal/telemetry"
)

func main() {
	dir := flag.String("dir", os.Getenv("BAMBU_TELEMETRY_DIR"), "telemetry directory (required unless BAMBU_TELEMETRY_DIR is set)")
	nomad := flag.String("nomad", "", "Nomad HTTP address: read the running job's latest 2 MiB stdout snapshot instead of local files")
	job := flag.String("job", "bambu-api", "Nomad job ID for -nomad")
	signal := flag.String("signal", "", "span, log, metric, or all when omitted")
	traceID := flag.String("trace-id", "", "exact trace ID from X-Trace-ID")
	since := flag.String("since", "", "inclusive RFC3339 timestamp")
	limit := flag.Int("limit", 100, "newest matching records, 1–500 (emitted in archive order)")
	flag.Parse()
	var after time.Time
	var err error
	if *since != "" {
		after, err = time.Parse(time.RFC3339, *since)
	}
	if err == nil && *dir == "" && *nomad == "" {
		err = fmt.Errorf("-dir or BAMBU_TELEMETRY_DIR is required")
	}
	var records []telemetry.Record
	if err == nil && *nomad != "" {
		var logs io.ReadCloser
		logs, err = nomadLogs(*nomad, *job)
		if err == nil {
			records, err = telemetry.QueryReader(logs, *signal, *traceID, after, *limit)
			logs.Close()
		}
	} else if err == nil {
		records, err = telemetry.Query(*dir, *signal, *traceID, after, *limit)
	}
	if err == nil {
		enc := json.NewEncoder(os.Stdout)
		for _, r := range records {
			if err = enc.Encode(r); err != nil {
				break
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bambu-telemetry:", err)
		os.Exit(1)
	}
}

// Only existing operator read-job/read-logs permissions are used. No exec,
// printer command, deployment, SSH, or public diagnostics endpoint is needed.
func nomadLogs(base, job string) (io.ReadCloser, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("-nomad must be an HTTP(S) address without credentials, query or fragment")
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, q url.Values) (*http.Response, error) {
		if ns := os.Getenv("NOMAD_NAMESPACE"); ns != "" {
			q.Set("namespace", ns)
		}
		req, err := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+path+"?"+q.Encode(), nil)
		if err != nil {
			return nil, fmt.Errorf("invalid Nomad request")
		}
		if token := os.Getenv("NOMAD_TOKEN"); token != "" {
			req.Header.Set("X-Nomad-Token", token)
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("Nomad read failed (network or timeout)")
		}
		if res.StatusCode != 200 {
			res.Body.Close()
			return nil, fmt.Errorf("Nomad read failed: HTTP %d", res.StatusCode)
		}
		return res, nil
	}
	res, err := get("/v1/job/"+url.PathEscape(job)+"/allocations", url.Values{})
	if err != nil {
		return nil, err
	}
	var allocations []struct {
		ID, ClientStatus string
		CreateIndex      uint64
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&allocations)
	res.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("invalid Nomad allocation response")
	}
	var id string
	var newest uint64
	for _, a := range allocations {
		if a.ClientStatus == "running" && a.CreateIndex >= newest {
			id, newest = a.ID, a.CreateIndex
		}
	}
	if id == "" {
		return nil, fmt.Errorf("no running allocation for this job")
	}
	res, err = get("/v1/client/fs/logs/"+url.PathEscape(id), url.Values{"task": {"server"}, "type": {"stdout"}, "origin": {"end"}, "offset": {"2097152"}, "plain": {"true"}, "follow": {"false"}})
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}
