// Package otel normalises OpenTelemetry trace exports in OTLP/JSON form
// (collector file exporter output) using the GenAI semantic conventions.
package otel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

const source = "otel"

// Adapter parses OTLP/JSON; Detectors find credentials in span attributes.
type Adapter struct {
	Detectors detect.Set
}

func (Adapter) Name() string { return source }

type anyValue struct {
	StringValue *string `json:"stringValue"`
	IntValue    *string `json:"intValue"` // OTLP/JSON encodes int64 as string
	BoolValue   *bool   `json:"boolValue"`
}

func (v anyValue) String() string {
	switch {
	case v.StringValue != nil:
		return *v.StringValue
	case v.IntValue != nil:
		return *v.IntValue
	case v.BoolValue != nil:
		return strconv.FormatBool(*v.BoolValue)
	}
	return ""
}

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type span struct {
	TraceID           string     `json:"traceId"`
	SpanID            string     `json:"spanId"`
	ParentSpanID      string     `json:"parentSpanId"`
	Name              string     `json:"name"`
	StartTimeUnixNano string     `json:"startTimeUnixNano"`
	Attributes        []keyValue `json:"attributes"`
}

type exportRequest struct {
	ResourceSpans []struct {
		Resource struct {
			Attributes []keyValue `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []struct {
			Spans []span `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func attrs(kvs []keyValue) map[string]string {
	m := make(map[string]string, len(kvs))
	for _, kv := range kvs {
		m[kv.Key] = kv.Value.String()
	}
	return m
}

// Parse reads a stream of ExportTraceServiceRequest objects, either one per
// line (collector file exporter) or pretty-printed and concatenated.
func (a Adapter) Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(trace.Event)) error {
	dec := json.NewDecoder(r)
	for n := 1; ; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var req exportRequest
		if err := dec.Decode(&req); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("%s: request %d: %w", source, n, err)
		}
		for _, rs := range req.ResourceSpans {
			res := attrs(rs.Resource.Attributes)
			for _, ss := range rs.ScopeSpans {
				for _, sp := range ss.Spans {
					for _, e := range a.convert(sp, res, log) {
						emit(e)
					}
				}
			}
		}
	}
}

func (a Adapter) convert(sp span, res map[string]string, log *slog.Logger) []trace.Event {
	nanos, err := strconv.ParseInt(sp.StartTimeUnixNano, 10, 64)
	if err != nil || sp.SpanID == "" {
		log.Warn("skipping span without id or start time", "source", source, "span", sp.SpanID)
		return nil
	}
	at := attrs(sp.Attributes)
	e := trace.Event{
		TS: time.Unix(0, nanos).UTC(), Source: source, Session: first(sp.TraceID, at["session.id"], at["gen_ai.conversation.id"]), // the span tree is per trace
		Span: sp.SpanID, ParentSpan: sp.ParentSpanID,
		Agent: first(at["gen_ai.agent.name"], res["gen_ai.agent.name"], res["service.name"]),
		Kind:  trace.KindSpan,
	}
	switch at["gen_ai.operation.name"] {
	case "invoke_agent":
		e.Kind, e.Target = trace.KindAgentInvoke, "agent:"+e.Agent
	case "execute_tool":
		e.Kind, e.Target = trace.KindToolCall, trace.ToolTarget(at["gen_ai.tool.name"], at["mcp.server.name"])
	}

	ids := a.directNHIs(at)
	if len(ids) == 0 || e.Kind == trace.KindSpan {
		return []trace.Event{e}
	}
	out := make([]trace.Event, 0, len(ids))
	for _, id := range ids {
		c := e
		c.NHI = id
		out = append(out, c)
	}
	return out
}

func (a Adapter) directNHIs(at map[string]string) []string {
	found := map[string]bool{}
	a.Detectors.DetectMap(at, func(_ string, f detect.Finding) { found[f.Fingerprint().ID] = true })
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
