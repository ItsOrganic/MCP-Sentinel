package trace

import (
	"testing"
	"time"
)

func TestCorrelateMergesProxyCallIntoAgentSideCall(t *testing.T) {
	sec := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	events := []Event{
		{TS: sec(0), Source: "claude-hooks", Session: "s1", Span: "cc:s1", Agent: "coder", Kind: KindAgentInvoke, Target: "agent:coder"},
		{TS: sec(1), Source: "claude-hooks", Session: "s1", Span: "cc:s1:reviewer", ParentSpan: "cc:s1", Agent: "reviewer", Kind: KindAgentInvoke, Target: "agent:reviewer"},
		{TS: sec(10), Source: "claude-hooks", Session: "s1", Span: "cc:t1", ParentSpan: "cc:s1:reviewer", Agent: "reviewer", Kind: KindToolCall, Target: "mcp:github/get_pr"},
		{TS: sec(20), Source: "claude-hooks", Session: "s1", Span: "cc:t2", ParentSpan: "cc:s1:reviewer", Agent: "reviewer", Kind: KindToolCall, Target: "mcp:github/get_pr"},
		// proxy saw both calls, slightly later, with a header credential
		{TS: sec(10.3), Source: "mcp-proxy", Session: "p", Span: "x1", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/get_pr", NHI: "hdr"},
		{TS: sec(20.2), Source: "mcp-proxy", Session: "p", Span: "x2", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/get_pr", NHI: "hdr"},
		// and one call with no agent-side twin inside the window
		{TS: sec(40), Source: "mcp-proxy", Session: "p", Span: "x3", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/get_pr", NHI: "hdr"},
	}

	g := Build(events, Options{CorrelateWindow: DefaultCorrelateWindow})
	merged := findEdge(g, "hdr", "reviewer", "coder > reviewer > mcp:github")
	if merged == nil || merged.Calls != 2 {
		t.Fatalf("merged edge: %+v\nall: %+v", merged, g.Edges)
	}
	if lone := findEdge(g, "hdr", "coder", "coder > mcp:github"); lone == nil || lone.Calls != 1 {
		t.Fatalf("unmatched proxy call should stay as-is: %+v", g.Edges)
	}

	if g := Build(events, Options{}); findEdge(g, "hdr", "coder", "coder > mcp:github").Calls != 3 {
		t.Fatal("correlation must be off when the window is 0")
	}
	if events[4].Agent != "coder" {
		t.Fatal("Build modified its input")
	}
}

func TestAliases(t *testing.T) {
	events := []Event{
		{TS: t0, Source: "bedrock-trace", Span: "r", Agent: "agent/SUP", Kind: KindAgentInvoke, Target: "agent:agent/SUP"},
		{TS: t0, Source: "bedrock-trace", Span: "c", ParentSpan: "r", Agent: "coder", Kind: KindToolCall, Target: "action:gh/x", NHI: "n"},
	}
	g := Build(events, Options{Aliases: map[string]string{"agent/SUP": "supervisor"}})
	if findEdge(g, "n", "coder", "supervisor > coder > action:gh") == nil {
		t.Fatalf("edges: %+v", g.Edges)
	}
}
