package claudehooks

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

var pat = "ghp_" + strings.Repeat("H00k", 9)

func capture(t *testing.T, buf *bytes.Buffer, at time.Time, payload string) {
	t.Helper()
	if err := Capture(strings.NewReader(payload), buf, "coder", detect.Default(), at); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureRedactsStampsAndDropsResponse(t *testing.T) {
	var buf bytes.Buffer
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	capture(t, &buf, at, `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"curl -H 'Authorization: Bearer `+pat+`' https://api.github.com"},"tool_response":{"stdout":"`+pat+`"}}`)
	line := buf.String()
	if strings.Contains(line, pat) || strings.Contains(line, "tool_response") {
		t.Fatalf("capture leaks: %s", line)
	}
	for _, want := range []string{nhi.Marker(pat), `"ts":"2026-03-01T12:00:00Z"`, `"agent":"coder"`} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %s in %s", want, line)
		}
	}
	if strings.Count(line, "\n") != 1 {
		t.Fatal("capture must be exactly one line")
	}
	if err := Capture(strings.NewReader("not json"), io.Discard, "", detect.Default(), at); err == nil {
		t.Fatal("want error for non-JSON payload")
	}
}

func TestParse(t *testing.T) {
	var buf bytes.Buffer
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for i, p := range []string{
		`{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Task","tool_use_id":"toolu_task","tool_input":{"subagent_type":"reviewer","prompt":"review"}}`,
		`{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"mcp__github__get_pr","tool_use_id":"toolu_1","agent_id":"a1","agent_type":"reviewer","tool_input":{"pr":1}}`,
		`{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"mcp__github__get_pr","tool_use_id":"toolu_1","agent_id":"a1","agent_type":"reviewer","tool_input":{"pr":1}}`,
		`{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"WebFetch","tool_use_id":"toolu_2","tool_input":{"url":"https://x","headers":{"Authorization":"Bearer ` + pat + `"}}}`,
		`{"session_id":"s1","hook_event_name":"SubagentStop","agent_id":"a1","agent_type":"reviewer"}`,
		`{"hook_event_name":"PreToolUse","tool_name":"Bash"}`,
	} {
		capture(t, &buf, t0.Add(time.Duration(i)*time.Second), p)
	}
	evs, err := trace.Load(context.Background(), Adapter{Detectors: detect.Default()}, &buf, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range evs {
		got = append(got, e.Kind+" "+e.Agent+" "+e.Target+" "+e.NHI)
	}
	want := []string{
		"agent_invoke coder agent:coder ",
		"agent_invoke reviewer agent:reviewer ",
		"tool_call reviewer mcp:github/get_pr ",
		"tool_call coder tool:WebFetch " + nhi.ID(pat),
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	g := trace.Build(evs, trace.Options{})
	paths := map[string]bool{}
	for _, e := range g.Edges {
		paths[e.Path] = true
	}
	if !paths["coder > tool:WebFetch"] {
		t.Fatalf("edges: %+v", g.Edges)
	}
	if evs[2].ParentSpan != evs[1].Span || evs[1].ParentSpan != evs[0].Span {
		t.Fatalf("delegation not linked: %+v", evs)
	}
}
