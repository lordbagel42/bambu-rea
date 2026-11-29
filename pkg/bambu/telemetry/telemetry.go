// Package telemetry instruments Bambu operations without recording credentials,
// request bodies, device/account identifiers, URLs, or arbitrary error text.
// Libraries use the process's OpenTelemetry providers (no-op unless configured).
package telemetry

import (
	"context"
	"errors"
	"net"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const scope = "github.com/lordbagel42/bambu-rea"

// Start starts an operation. Names and attributes must be bounded, non-secret
// labels, not user input. Finish must be called once, including on failure.
func Start(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, func(error)) {
	ctx, span := otel.Tracer(scope).Start(ctx, name, trace.WithAttributes(attrs...))
	started := time.Now()
	return ctx, func(err error) {
		outcome := "ok"
		severity := log.SeverityInfo
		if err != nil {
			outcome = "error"
			severity = log.SeverityError
			kind := ErrorType(err)
			span.SetAttributes(attribute.String("error.type", kind))
			span.SetStatus(codes.Error, kind)
			attrs = append(attrs, attribute.String("error.type", kind))
		}
		attrs = append(attrs, attribute.String("bambu.operation", name), attribute.String("bambu.outcome", outcome))
		// Metrics deliberately exclude request/trace/device identifiers.
		meter := otel.Meter(scope)
		calls, _ := meter.Int64Counter("bambu.operation.count")
		duration, _ := meter.Float64Histogram("bambu.operation.duration", metric.WithUnit("s"))
		options := metric.WithAttributes(attribute.String("bambu.operation", name), attribute.String("bambu.outcome", outcome))
		calls.Add(ctx, 1, options)
		duration.Record(ctx, time.Since(started).Seconds(), options)
		emit(ctx, "operation.completed", severity, attrs...)
		span.End()
	}
}

// Event records a structured, trace-correlated OTel log and span event. It does
// not accept an error or payload: callers must select safe diagnostic fields.
func Event(ctx context.Context, name string, attrs ...attribute.KeyValue) {
	emit(ctx, name, log.SeverityInfo, attrs...)
}

func emit(ctx context.Context, name string, severity log.Severity, attrs ...attribute.KeyValue) {
	trace.SpanFromContext(ctx).AddEvent(name, trace.WithAttributes(attrs...))
	trace.SpanFromContext(ctx).SetAttributes(attrs...)
	var record log.Record
	record.SetTimestamp(time.Now())
	record.SetSeverity(severity)
	record.SetBody(log.StringValue(name))
	for _, a := range attrs {
		record.AddAttributes(log.KeyValueFromAttribute(a))
	}
	global.Logger(scope).Emit(ctx, record)
}

// Count aggregates high-volume traffic without logging individual frames or
// MQTT reports. Name must be a static instrument name, never caller input.
func Count(ctx context.Context, name string, n int64) {
	c, _ := otel.Meter(scope).Int64Counter(name)
	c.Add(ctx, n)
}

// Active tracks open resources; callers pair +1 and -1 on every exit path.
func Active(ctx context.Context, name string, delta int64) {
	g, _ := otel.Meter(scope).Int64UpDownCounter(name)
	g.Add(ctx, delta)
}

// ErrorType classifies failures without leaking URLs, payloads, tokens or
// upstream messages from err.Error(). Service-specific numeric codes are
// recorded separately by the operation that understands them.
func ErrorType(err error) string {
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "operation_failed"
}
