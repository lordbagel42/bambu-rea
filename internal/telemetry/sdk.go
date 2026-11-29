package telemetry

import (
	"context"
	"errors"
	"log"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	olog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/metric"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Setup enables local diagnostics and, only when an OTLP endpoint is explicitly
// configured, OTLP/HTTP export. No resource/environment/command-line detector is
// used. Shutdown flushes every signal even if another exporter fails.
func Setup(ctx context.Context, dir, version string) (func(context.Context) error, error) {
	if os.Getenv("OTEL_SDK_DISABLED") == "true" {
		return func(context.Context) error { return nil }, nil
	}
	// All three SDK providers merge resource.Environment even with WithResource.
	// Reject arbitrary resource metadata rather than silently exporting it.
	if os.Getenv("OTEL_RESOURCE_ATTRIBUTES") != "" {
		return nil, errors.New("OTEL_RESOURCE_ATTRIBUTES is unsupported: telemetry uses fixed safe resource fields")
	}
	for _, signal := range []string{"", "TRACES_", "METRICS_", "LOGS_"} {
		p := os.Getenv("OTEL_EXPORTER_OTLP_" + signal + "PROTOCOL")
		if p != "" && p != "http/protobuf" {
			return nil, errors.New("telemetry supports OTLP http/protobuf only")
		}
	}
	a, err := openArchive(dir, version)
	if err != nil {
		return nil, errors.New("cannot open local telemetry archive")
	}
	a.instance = uuid.NewString()
	r := resource.NewWithAttributes("", attribute.String("service.name", "bambu-api"), attribute.String("service.version", version), attribute.String("service.instance.id", a.instance))
	tp := sdktrace.NewTracerProvider(sdktrace.WithResource(r), sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithBatcher(&spanExporter{a}, sdktrace.WithBatchTimeout(time.Second), sdktrace.WithMaxQueueSize(8192)))
	logOpts := []sdklog.LoggerProviderOption{sdklog.WithResource(r), sdklog.WithProcessor(sdklog.NewBatchProcessor(&logExporter{a}, sdklog.WithExportInterval(time.Second), sdklog.WithMaxQueueSize(8192)))}
	opts := []sdkmetric.Option{sdkmetric.WithResource(r), sdkmetric.WithReader(sdkmetric.NewPeriodicReader(&metricExporter{a}, sdkmetric.WithInterval(15*time.Second)))}
	cleanup := func() {
		_ = tp.Shutdown(ctx)
		_ = sdklog.NewLoggerProvider(logOpts...).Shutdown(ctx)
		_ = sdkmetric.NewMeterProvider(opts...).Shutdown(ctx)
		_ = a.close(ctx)
	}
	if hasEndpoint("TRACES") {
		e, err := otlptracehttp.New(ctx, otlptracehttp.WithTimeout(5*time.Second))
		if err != nil {
			cleanup()
			return nil, errors.New("cannot configure trace exporter")
		}
		tp.RegisterSpanProcessor(sdktrace.NewBatchSpanProcessor(e, sdktrace.WithMaxQueueSize(8192)))
	}
	if hasEndpoint("LOGS") {
		e, err := otlploghttp.New(ctx, otlploghttp.WithTimeout(5*time.Second))
		if err != nil {
			cleanup()
			return nil, errors.New("cannot configure log exporter")
		}
		logOpts = append(logOpts, sdklog.WithProcessor(sdklog.NewBatchProcessor(e, sdklog.WithMaxQueueSize(8192))))
	}
	if hasEndpoint("METRICS") {
		e, err := otlpmetrichttp.New(ctx, otlpmetrichttp.WithTimeout(5*time.Second))
		if err != nil {
			cleanup()
			return nil, errors.New("cannot configure metric exporter")
		}
		opts = append(opts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(e, sdkmetric.WithInterval(15*time.Second))))
	}
	lp := sdklog.NewLoggerProvider(logOpts...)
	mp := sdkmetric.NewMeterProvider(opts...)
	otel.SetTracerProvider(tp)
	global.SetLoggerProvider(lp)
	otel.SetMeterProvider(mp)
	// SDK errors can include exporter URLs/headers; keep stderr safe too.
	var lastError atomic.Int64
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {
		now := time.Now().Unix()
		previous := lastError.Load()
		if now-previous < 60 || !lastError.CompareAndSwap(previous, now) {
			return
		}
		log.Print("telemetry export failed; diagnostics may be incomplete")
		_ = a.write(Record{Time: time.Now(), Signal: "log", Name: "telemetry.export_failed", Status: "error"})
	}))
	registerRuntime(mp.Meter("bambu.runtime"), a)
	return func(ctx context.Context) error {
		// An unreachable remote exporter must not consume the time budget for
		// another signal's local flush.
		var errs [3]error
		var wg sync.WaitGroup
		for i, shutdown := range []func(context.Context) error{tp.Shutdown, lp.Shutdown, mp.Shutdown} {
			wg.Add(1)
			go func() { defer wg.Done(); errs[i] = shutdown(ctx) }()
		}
		wg.Wait()
		return errors.Join(errs[0], errs[1], errs[2], a.close(ctx))
	}, nil
}

func hasEndpoint(signal string) bool {
	return os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_"+signal+"_ENDPOINT") != ""
}

func attributes(attrs []attribute.KeyValue) map[string]any {
	out := make(map[string]any, len(attrs))
	for _, a := range attrs {
		out[string(a.Key)] = a.Value.AsInterface()
	}
	return out
}

type spanExporter struct{ a *archive }

func (e *spanExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	var resultErr error
	for _, s := range spans {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.a.write(Record{Time: s.EndTime(), Signal: "span", Name: s.Name(), TraceID: s.SpanContext().TraceID().String(), SpanID: s.SpanContext().SpanID().String(), ParentID: s.Parent().SpanID().String(), Duration: s.EndTime().Sub(s.StartTime()).Seconds(), Status: s.Status().Code.String(), Attributes: attributes(s.Attributes())}); err != nil {
			resultErr = err
		}
	}
	return resultErr
}
func (e *spanExporter) Shutdown(context.Context) error { return nil }

type logExporter struct{ a *archive }

func (e *logExporter) Export(ctx context.Context, records []sdklog.Record) error {
	var resultErr error
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		attrs := map[string]any{}
		r.WalkAttributes(func(kv olog.KeyValue) bool {
			switch kv.Value.Kind() {
			case olog.KindString:
				attrs[kv.Key] = kv.Value.AsString()
			case olog.KindBool:
				attrs[kv.Key] = kv.Value.AsBool()
			case olog.KindInt64:
				attrs[kv.Key] = kv.Value.AsInt64()
			case olog.KindFloat64:
				attrs[kv.Key] = kv.Value.AsFloat64()
			}
			return true
		})
		if err := e.a.write(Record{Time: r.Timestamp(), Signal: "log", Name: r.Body().AsString(), TraceID: r.TraceID().String(), SpanID: r.SpanID().String(), Status: r.Severity().String(), Attributes: attrs}); err != nil {
			resultErr = err
		}
	}
	return resultErr
}
func (e *logExporter) Shutdown(context.Context) error   { return nil }
func (e *logExporter) ForceFlush(context.Context) error { return nil }

type metricExporter struct{ a *archive }

func (e *metricExporter) Temporality(k sdkmetric.InstrumentKind) metricdata.Temporality {
	return sdkmetric.DefaultTemporalitySelector(k)
}
func (e *metricExporter) Aggregation(k sdkmetric.InstrumentKind) sdkmetric.Aggregation {
	return sdkmetric.DefaultAggregationSelector(k)
}
func (e *metricExporter) ForceFlush(context.Context) error { return nil }
func (e *metricExporter) Shutdown(context.Context) error   { return nil }
func (e *metricExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	var resultErr error
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if err := ctx.Err(); err != nil {
				return err
			}
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, p := range data.DataPoints {
					if err := e.a.write(Record{Time: p.Time, Signal: "metric", Name: m.Name, Attributes: attributes(p.Attributes.ToSlice()), Value: p.Value}); err != nil {
						resultErr = err
					}
				}
			case metricdata.Gauge[int64]:
				for _, p := range data.DataPoints {
					if err := e.a.write(Record{Time: p.Time, Signal: "metric", Name: m.Name, Attributes: attributes(p.Attributes.ToSlice()), Value: p.Value}); err != nil {
						resultErr = err
					}
				}
			case metricdata.Histogram[float64]:
				for _, p := range data.DataPoints {
					if err := e.a.write(Record{Time: p.Time, Signal: "metric", Name: m.Name, Attributes: attributes(p.Attributes.ToSlice()), Value: map[string]any{"count": p.Count, "sum": p.Sum, "bounds": p.Bounds, "buckets": p.BucketCounts}}); err != nil {
						resultErr = err
					}
				}
			}
		}
	}
	return resultErr
}

func registerRuntime(m metric.Meter, a *archive) {
	g, _ := m.Int64ObservableGauge("bambu.runtime.goroutines")
	heap, _ := m.Int64ObservableGauge("bambu.runtime.heap.bytes", metric.WithUnit("By"))
	gc, _ := m.Int64ObservableGauge("bambu.runtime.gc.cycles")
	drops, _ := m.Int64ObservableGauge("bambu.telemetry.stdout.dropped")
	failed, _ := m.Int64ObservableGauge("bambu.telemetry.stdout.failed")
	_, _ = m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		o.ObserveInt64(g, int64(runtime.NumGoroutine()))
		o.ObserveInt64(heap, int64(mem.HeapAlloc))
		o.ObserveInt64(gc, int64(mem.NumGC))
		o.ObserveInt64(drops, a.outputDrops.Load())
		var outputFailed int64
		if a.outputFailed.Load() {
			outputFailed = 1
		}
		o.ObserveInt64(failed, outputFailed)
		return nil
	}, g, heap, gc, drops, failed)
}
