package adapters

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

// FuzzAdapters feeds arbitrary input to every adapter: none may panic, and
// every event that survives Load must validate.
func FuzzAdapters(f *testing.F) {
	for _, s := range []string{
		`{"ts":"2026-03-01T12:00:00Z","source":"mcp-proxy","session":"s","span":"a","client":"c","server":"g","tool":"t","credentials":[{"nhi":"x","where":"env:A"}]}`,
		`{"trace":{"sessionId":"s","eventTime":"2026-03-01 12:00:00+00:00","callerChain":[{"agentAliasArn":"a/b/c"}],"trace":{"orchestrationTrace":{"invocationInput":{"traceId":"t","actionGroupInvocationInput":{"actionGroupName":"g","function":"f","parameters":[{"name":"token","value":"v"}]}}}}}}`,
		`{"resourceSpans":[{"scopeSpans":[{"spans":[{"spanId":"a","startTimeUnixNano":"1","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}}]}]}]}]}`,
		`{"ts":"2026-03-01T12:00:00Z","session_id":"s","hook_event_name":"PreToolUse","tool_name":"Task","tool_input":{"subagent_type":"r"}}`,
		`{"ts":"2026-03-01T12:00:00Z","source":"x","kind":"holds","target":"mcp:a","nhi":"n"}`,
		`{"object":"trace.span","id":"s","trace_id":"t","parent_id":"p","started_at":"2026-03-01T12:00:00+00:00","span_data":{"type":"function","name":"f","input":"{\"token\":\"v\"}","mcp_data":{"server":"g"}}}`,
		`{"object":"trace.span","id":"p","trace_id":"t","parent_id":"s","started_at":"2026-03-01T12:00:00","span_data":{"type":"agent","name":"a"}}`,
		"\n\n{", `[]`, `null`,
	} {
		f.Add(s)
	}
	adapters := All(detect.Default())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.Fuzz(func(t *testing.T, in string) {
		for _, name := range Names(adapters) {
			evs, err := trace.Load(context.Background(), adapters[name], strings.NewReader(in), log)
			if err != nil {
				continue
			}
			for _, e := range evs {
				if err := e.Validate(); err != nil {
					t.Fatalf("%s produced invalid event %+v: %v", name, e, err)
				}
			}
			trace.Build(evs, trace.Options{CorrelateWindow: trace.DefaultCorrelateWindow})
		}
	})
}
