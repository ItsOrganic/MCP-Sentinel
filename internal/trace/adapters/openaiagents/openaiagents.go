// Package openaiagents normalises OpenAI Agents SDK traces: one exported span
// per line, as written by a TracingProcessor that appends span.export() (see
// scripts/openai_agents_capture.py). Field names follow the SDK's
// src/agents/tracing/spans.py (id, trace_id, parent_id, started_at, span_data)
// and span_data.py (agent: name; function: name, input, mcp_data; handoff:
// from_agent, to_agent).
package openaiagents

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

const source = "openai-agents"

// Adapter parses exported spans; Detectors find credentials in tool inputs.
type Adapter struct {
	Detectors detect.Set
}

func (Adapter) Name() string { return source }

type span struct {
	Object    string     `json:"object"` // "trace.span"
	ID        string     `json:"id"`
	TraceID   string     `json:"trace_id"`
	ParentID  string     `json:"parent_id"`
	StartedAt trace.Time `json:"started_at"`
	Data      struct {
		Type      string         `json:"type"`
		Name      string         `json:"name"`
		Input     any            `json:"input"`
		MCPData   map[string]any `json:"mcp_data"`
		FromAgent string         `json:"from_agent"`
		ToAgent   string         `json:"to_agent"`
	} `json:"span_data"`
}

func (a Adapter) Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(trace.Event)) error {
	byTrace := map[string][]*span{}
	err := trace.EachJSONLine(ctx, r, log, source, func(s span) {
		switch {
		case s.Object == "trace": // trace headers carry no spans
		case s.Object != "trace.span" || s.ID == "" || s.TraceID == "":
			log.Warn("skipping record that is not an exported span", "source", source, "object", s.Object)
		default:
			byTrace[s.TraceID] = append(byTrace[s.TraceID], &s)
		}
	})
	if err != nil {
		return err
	}

	traceIDs := make([]string, 0, len(byTrace))
	for id := range byTrace {
		traceIDs = append(traceIDs, id)
	}
	slices.Sort(traceIDs)

	for _, id := range traceIDs {
		for _, e := range a.convertTrace(byTrace[id], log) {
			emit(e)
		}
		delete(byTrace, id)
	}
	return nil
}

// convertTrace handles one trace. Spans are processed in start order so a
// handoff is seen before the agent span it hands off to.
func (a Adapter) convertTrace(spans []*span, log *slog.Logger) []trace.Event {
	slices.SortFunc(spans, func(x, y *span) int {
		if c := x.StartedAt.Compare(y.StartedAt.Time); c != 0 {
			return c
		}
		return cmp.Compare(x.ID, y.ID)
	})
	byID := make(map[string]*span, len(spans))
	for _, s := range spans {
		byID[s.ID] = s
	}
	parent := func(s *span) string { return s.ParentID }

	// agentSpan returns the nearest enclosing agent span (including s).
	agentSpan := func(s *span) *span {
		seen := map[string]bool{}
		for s != nil && !seen[s.ID] {
			seen[s.ID] = true
			if s.Data.Type == "agent" {
				return s
			}
			s = byID[parent(s)]
		}
		return nil
	}

	// The SDK starts the receiving agent's span at the top level of the
	// trace; link it to the agent that handed off so chains are complete.
	handoffFrom := map[string]string{} // to_agent -> handing-off agent span id
	reparent := map[string]string{}
	for _, s := range spans {
		switch s.Data.Type {
		case "handoff":
			if from := agentSpan(byID[s.ParentID]); from != nil && s.Data.ToAgent != "" {
				handoffFrom[s.Data.ToAgent] = from.ID
			}
		case "agent":
			if agentSpan(byID[s.ParentID]) == nil {
				if from, ok := handoffFrom[s.Data.Name]; ok {
					reparent[s.ID] = from
					delete(handoffFrom, s.Data.Name)
				}
			}
		}
	}
	// From here on agentSpan (which calls parent) follows handoff links too.
	parent = func(s *span) string {
		if p, ok := reparent[s.ID]; ok {
			return p
		}
		return s.ParentID
	}

	var out []trace.Event
	for _, s := range spans {
		e := trace.Event{TS: s.StartedAt.Time, Source: source, Session: s.TraceID, Span: s.ID, ParentSpan: parent(s), Kind: trace.KindSpan}
		if ag := agentSpan(s); ag != nil {
			e.Agent = ag.Data.Name
		}
		switch s.Data.Type {
		case "agent":
			e.Kind, e.Target = trace.KindAgentInvoke, "agent:"+s.Data.Name
		case "function":
			server, _ := s.Data.MCPData["server"].(string)
			e.Kind, e.Target = trace.KindToolCall, trace.ToolTarget(s.Data.Name, server)
		}
		if e.Kind != trace.KindSpan && (e.TS.IsZero() || e.Agent == "") {
			log.Warn("skipping span without start time or enclosing agent", "source", source, "span", s.ID, "type", s.Data.Type)
			continue
		}
		ids := a.directNHIs(s)
		if e.Kind != trace.KindToolCall || len(ids) == 0 {
			out = append(out, e)
			continue
		}
		for _, id := range ids {
			c := e
			c.NHI = id
			out = append(out, c)
		}
	}
	return out
}

// directNHIs finds credentials in a function span's input, which the SDK
// records as the JSON-encoded tool arguments.
func (a Adapter) directNHIs(s *span) []string {
	input := s.Data.Input
	if str, ok := input.(string); ok {
		var decoded any
		if json.Unmarshal([]byte(str), &decoded) == nil {
			input = decoded
		}
	}
	found := map[string]bool{}
	a.Detectors.WalkJSON("", input, func(_ string, f detect.Finding) { found[f.Fingerprint().ID] = true })
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
