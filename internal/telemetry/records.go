// Package telemetry configures the service's OpenTelemetry SDK and bounded
// operator-only local diagnostic archive. No diagnostic HTTP route is exposed.
package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/trace"
)

const (
	maxFileBytes   = 8 << 20
	maxFiles       = 4
	maxRecordBytes = 8 << 10
)

// Record is a locally retained OTel signal. The CLI emits these as JSONL.
type Record struct {
	Time       time.Time      `json:"time"`
	Signal     string         `json:"signal"`
	Name       string         `json:"name"`
	Version    string         `json:"version,omitempty"`
	Instance   string         `json:"instance,omitempty"`
	TraceID    string         `json:"traceId,omitempty"`
	SpanID     string         `json:"spanId,omitempty"`
	ParentID   string         `json:"parentId,omitempty"`
	Duration   float64        `json:"durationSeconds,omitempty"`
	Status     string         `json:"status,omitempty"`
	Attributes map[string]any `json:"attributes,omitempty"`
	Value      any            `json:"value,omitempty"`
}

type archive struct {
	mu           sync.Mutex
	dir, version string
	instance     string
	file         *os.File
	size         int64
	err          error
	closed       bool
	output       chan []byte
	outputDone   chan struct{}
	outputFailed atomic.Bool
	outputDrops  atomic.Int64
}

func openArchive(dir, version string) (*archive, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	a := &archive{dir: dir, version: version}
	var stdout io.Writer = os.Stdout
	if os.Getenv("BAMBU_TELEMETRY_STDOUT") == "0" {
		stdout = io.Discard
	}
	f, err := os.OpenFile(filepath.Join(dir, "telemetry.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	a.file, a.size = f, info.Size()
	a.output, a.outputDone = make(chan []byte, 1024), make(chan struct{})
	go func() {
		defer close(a.outputDone)
		for b := range a.output {
			if _, err := stdout.Write(b); err != nil {
				a.outputDrops.Add(1)
				if !a.outputFailed.Swap(true) {
					log.Print("telemetry stdout copy failed; use local archive")
				}
			}
		}
	}()
	return a, nil
}

func (a *archive) write(r Record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("telemetry archive is closed")
	}
	r.Version = a.version
	r.Instance = a.instance
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > maxRecordBytes {
		return errors.New("telemetry record exceeds 8 KiB")
	}
	// Nomad's existing operator log API provides agent access without a new
	// public admin endpoint or SSH. It has its own scheduler-managed retention.
	// A stalled scheduler log pipe must not stop local persistence or shutdown.
	select {
	case a.output <- b:
	default:
		a.outputDrops.Add(1)
	}
	if a.err != nil {
		return a.err
	}
	if a.size+int64(len(b)) > maxFileBytes {
		if err = a.rotate(); err != nil {
			a.err = err
			log.Print("telemetry archive rotation failed; local diagnostics incomplete")
			return err
		}
	}
	n, err := a.file.Write(b)
	a.size += int64(n)
	if err != nil {
		a.err = err
		log.Print("telemetry archive write failed; local diagnostics incomplete")
	}
	return err
}

func (a *archive) rotate() error {
	if err := a.file.Close(); err != nil {
		return err
	}
	base := filepath.Join(a.dir, "telemetry.jsonl")
	for i := maxFiles - 1; i >= 1; i-- {
		old := base
		if i > 1 {
			old = fmt.Sprintf("%s.%d", base, i-1)
		}
		if err := os.Rename(old, fmt.Sprintf("%s.%d", base, i)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := os.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	a.file, a.size = f, 0
	return nil
}

func (a *archive) close(ctx context.Context) error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	err := errors.Join(a.err, a.file.Close())
	close(a.output)
	a.mu.Unlock()
	select {
	case <-a.outputDone:
		return err
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
}

// Query selects the newest matching records, in archive order. Access to
// the directory is operator access, not a Bambu account permission. Concurrent
// rotation can omit a record; it never blocks a printer command or camera feed.
func Query(dir, signal, traceID string, since time.Time, limit int) ([]Record, error) {
	var readers []io.Reader
	for i := maxFiles - 1; i >= 0; i-- {
		path := filepath.Join(dir, "telemetry.jsonl")
		if i > 0 {
			path = fmt.Sprintf("%s.%d", path, i)
		}
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		readers = append(readers, io.LimitReader(f, maxFileBytes))
	}
	if len(readers) == 0 {
		return nil, errors.New("no telemetry archive; check BAMBU_TELEMETRY_DIR and service readiness")
	}
	return query(readers, signal, traceID, since, limit)
}

// QueryReader selects records from a bounded scheduler log snapshot, ignoring
// non-JSON lines and a partial first/last record at the snapshot boundary.
func QueryReader(r io.Reader, signal, traceID string, since time.Time, limit int) ([]Record, error) {
	return query([]io.Reader{io.LimitReader(r, 2<<20)}, signal, traceID, since, limit)
}

func query(readers []io.Reader, signal, traceID string, since time.Time, limit int) ([]Record, error) {
	if limit < 1 || limit > 500 {
		return nil, errors.New("limit must be between 1 and 500")
	}
	if signal != "" && signal != "span" && signal != "log" && signal != "metric" {
		return nil, errors.New("signal must be span, log, or metric")
	}
	if traceID != "" {
		if _, err := trace.TraceIDFromHex(traceID); err != nil {
			return nil, errors.New("trace-id must be a nonzero 32-character hex trace ID")
		}
	}
	records := make([]Record, limit)
	n := 0
	for _, r := range readers {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 4096), maxRecordBytes+1)
		for sc.Scan() {
			var r Record
			// A concurrent writer may leave the last line incomplete.
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			if r.Time.IsZero() || (r.Signal != "span" && r.Signal != "log" && r.Signal != "metric") {
				continue
			}
			if (signal != "" && r.Signal != signal) || (traceID != "" && r.TraceID != traceID) || r.Time.Before(since) {
				continue
			}
			records[n%limit] = r
			n++
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	if n <= limit {
		return records[:n], nil
	}
	return append(records[n%limit:], records[:n%limit]...), nil
}
