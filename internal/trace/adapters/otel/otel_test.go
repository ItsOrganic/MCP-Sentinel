package otel

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

func TestParseGenAISpans(t *testing.T) {
	in := `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}}]},"scopeSpans":[{"spans":[
 {"traceId":"tr","spanId":"aa01","name":"invoke_agent reviewer","startTimeUnixNano":"1772366400000000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"invoke_agent"}},{"key":"gen_ai.agent.name","value":{"stringValue":"reviewer"}},{"key":"session.id","value":{"stringValue":"sess-a"}}]},
 {"traceId":"tr","spanId":"aa02","parentSpanId":"aa01","name":"chat","startTimeUnixNano":"1772366401000000000","attributes":[{"key":"gen_ai.agent.name","value":{"stringValue":"reviewer"}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":"123456789"}}]},
 {"traceId":"tr","spanId":"aa03","parentSpanId":"aa02","name":"execute_tool","startTimeUnixNano":"1772366402000000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}},{"key":"gen_ai.tool.name","value":{"stringValue":"mcp__github__get_pr"}},{"key":"gen_ai.agent.name","value":{"stringValue":"reviewer"}}]},
 {"traceId":"tr","spanId":"aa04","parentSpanId":"aa01","startTimeUnixNano":"1772366403000000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}},{"key":"gen_ai.tool.name","value":{"stringValue":"fetch"}},{"key":"http.request.header.authorization","value":{"stringValue":"Bearer abcdefghijklmnop12345"}}]},
 {"spanId":"","startTimeUnixNano":"x"}
]}]}]}
`
	evs, err := trace.Load(context.Background(), Adapter{Detectors: detect.Default()}, strings.NewReader(in), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 4 {
		t.Fatalf("want 4 events, got %+v", evs)
	}
	if evs[0].Session != "tr" || evs[1].Kind != trace.KindSpan || evs[1].NHI != "" {
		t.Fatalf("events: %+v", evs[:2])
	}
	if evs[2].Target != "mcp:github/get_pr" || evs[3].Target != "tool:fetch" || evs[3].NHI == "" || evs[3].Agent != "claude-code" {
		t.Fatalf("tool events: %+v", evs[2:])
	}
	g := trace.Build(append(evs, trace.Event{Source: "events", Kind: trace.KindHolds, Target: "mcp:github", NHI: "app"}), trace.Options{})
	var paths []string
	for _, e := range g.Edges {
		paths = append(paths, e.Agent+"|"+e.Path)
	}
	sort.Strings(paths)
	want := "claude-code|reviewer > claude-code > tool:fetch reviewer|reviewer > mcp:github"
	if strings.Join(paths, " ") != want {
		t.Fatalf("paths: %v", paths)
	}
}

func TestParseRejectsCorruptStream(t *testing.T) {
	err := Adapter{Detectors: detect.Default()}.Parse(context.Background(), strings.NewReader(`{"resourceSpans": [`), slog.New(slog.NewTextHandler(io.Discard, nil)), func(trace.Event) {})
	if err == nil {
		t.Fatal("want error for truncated export")
	}
}
