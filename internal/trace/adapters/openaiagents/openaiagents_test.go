package openaiagents

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

var pat = "ghp_" + strings.Repeat("0pen", 9)

// Shape follows SpanImpl.export(): supervisor hands off to coder, whose span
// the SDK starts at the top level; coder calls an MCP tool with a PAT in its
// arguments, and a plain function tool.
var capture = `{"object":"trace","id":"trace_1","workflow_name":"lab"}
{"object":"trace.span","id":"span_sup","trace_id":"trace_1","parent_id":null,"started_at":"2026-03-01T12:00:00.000001+00:00","ended_at":"2026-03-01T12:00:09+00:00","span_data":{"type":"agent","name":"supervisor","handoffs":["coder"],"tools":[],"output_type":"str"},"error":null}
{"object":"trace.span","id":"span_gen","trace_id":"trace_1","parent_id":"span_sup","started_at":"2026-03-01T12:00:01+00:00","ended_at":null,"span_data":{"type":"generation"},"error":null}
{"object":"trace.span","id":"span_ho","trace_id":"trace_1","parent_id":"span_sup","started_at":"2026-03-01T12:00:02+00:00","ended_at":null,"span_data":{"type":"handoff","from_agent":"supervisor","to_agent":"coder"},"error":null}
{"object":"trace.span","id":"span_coder","trace_id":"trace_1","parent_id":null,"started_at":"2026-03-01T12:00:03+00:00","ended_at":null,"span_data":{"type":"agent","name":"coder","handoffs":[],"tools":["create_issue"],"output_type":"str"},"error":null}
{"object":"trace.span","id":"span_fn","trace_id":"trace_1","parent_id":"span_coder","started_at":"2026-03-01T12:00:04+00:00","ended_at":null,"span_data":{"type":"function","name":"create_issue","input":"{\"title\":\"bug\",\"token\":\"` + pat + `\"}","output":"ok","mcp_data":{"server":"github"}},"error":null}
{"object":"trace.span","id":"span_fn2","trace_id":"trace_1","parent_id":"span_coder","started_at":"2026-03-01T12:00:05+00:00","ended_at":null,"span_data":{"type":"function","name":"lookup","input":"{}","output":"x","mcp_data":null},"error":null}
{"object":"something.else"}
`

func TestParse(t *testing.T) {
	evs, err := trace.Load(context.Background(), Adapter{Detectors: detect.Default()}, strings.NewReader(capture), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range evs {
		got = append(got, e.Kind+"|"+e.Agent+"|"+e.Target+"|"+e.ParentSpan+"|"+e.NHI)
	}
	want := []string{
		"agent_invoke|supervisor|agent:supervisor||",
		"span|supervisor||span_sup|",
		"span|supervisor||span_sup|",
		"agent_invoke|coder|agent:coder|span_sup|",
		"tool_call|coder|mcp:github/create_issue|span_coder|" + nhi.ID(pat),
		"tool_call|coder|tool:lookup|span_coder|",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	g := trace.Build(evs, trace.Options{})
	if len(g.Edges) != 1 || g.Edges[0].Path != "supervisor > coder > mcp:github" || g.Edges[0].Uses[0] != trace.UseDirect {
		t.Fatalf("edges: %+v", g.Edges)
	}
}
