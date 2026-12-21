package trace

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
	"github.com/ItsOrganic/MCP-Sentinel/internal/scan"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func at(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

func labScenario() ([]Event, *scan.Inventory) {
	events := []Event{
		// supervisor delegates to coder, passing the PAT along.
		{TS: at(0), Source: "bedrock-trace", Session: "s-91", Span: "p-1", Agent: "supervisor", Kind: KindAgentInvoke, Target: "agent:supervisor", NHI: "pat"},
		{TS: at(0), Source: "bedrock-trace", Session: "s-91", Span: "p-3", ParentSpan: "p-1", Agent: "coder", Kind: KindAgentInvoke, Target: "agent:coder"},
		// structural LLM span between agent and tool call
		{TS: at(1), Source: "otel", Session: "s-91", Span: "llm-1", ParentSpan: "p-3", Agent: "coder", Kind: KindSpan},
		// coder calls github twice with the PAT on the call
		{TS: at(2), Source: "bedrock-trace", Session: "s-91", Span: "p-7", ParentSpan: "llm-1", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/create_issue", NHI: "pat"},
		{TS: at(5), Source: "bedrock-trace", Session: "s-91", Span: "p-8", ParentSpan: "p-3", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/list_issues", NHI: "pat"},
		// the same call observed twice (two credentials on one call) counts once
		{TS: at(5), Source: "bedrock-trace", Session: "s-91", Span: "p-8", ParentSpan: "p-3", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/list_issues", NHI: "other"},
		// github server holds the app key at launch (proxy env)
		{Source: "mcp-proxy", Kind: KindHolds, Target: "mcp:github", NHI: "appkey"},
		// a reviewer and qa agent also use the PAT
		{TS: at(9), Source: "mcp-proxy", Session: "x", Span: "r-1", Agent: "reviewer", Kind: KindToolCall, Target: "mcp:github/get_pr", NHI: "pat"},
		{TS: at(10), Source: "otel", Session: "y", Span: "q-1", Agent: "qa", Kind: KindToolCall, Target: "tool:http", NHI: "pat"},
		// Lambda action group holds an execution role
		{Source: "events", Kind: KindHolds, Target: "action:deploy", NHI: "role"},
		{TS: at(11), Source: "bedrock-trace", Session: "s-91", Span: "p-9", ParentSpan: "p-3", Agent: "coder", Kind: KindToolCall, Target: "action:deploy/run"},
	}
	inv := &scan.Inventory{NHIs: []scan.NHI{
		{Fingerprint: nhi.Fingerprint{ID: "pat"}, Detector: "github-pat", Redacted: "ghp_****(40)",
			Wiring: []scan.Wiring{{Agent: "coder", Server: "github"}, {Agent: "reviewer", Server: "github"}}},
		{Fingerprint: nhi.Fingerprint{ID: "appkey"}, Detector: "keyed-secret",
			Wiring: []scan.Wiring{{Agent: "coder", Server: "github"}}},
		{Fingerprint: nhi.Fingerprint{ID: "stale"}, Detector: "slack-token",
			Wiring: []scan.Wiring{{Agent: "coder", Server: "slack"}}},
	}}
	return events, inv
}

func findEdge(g Graph, id, agent, path string) *Edge {
	for i := range g.Edges {
		if e := g.Edges[i]; e.NHI == id && e.Agent == agent && e.Path == path {
			return &g.Edges[i]
		}
	}
	return nil
}

func hasRisk(g Graph, kind, id, agents string) bool {
	for _, r := range g.Risks {
		if r.Kind == kind && r.NHI == id && strings.Join(r.Agents, ",") == agents {
			return true
		}
	}
	return false
}

func TestBuildResolvesDirectImplicitAndDelegation(t *testing.T) {
	events, inv := labScenario()
	g := Build(events, Options{Inventory: inv})

	e := findEdge(g, "pat", "coder", "supervisor > coder > mcp:github")
	if e == nil {
		t.Fatalf("missing delegated direct edge; edges: %+v", g.Edges)
	}
	if e.Calls != 2 || !e.FirstSeen.Equal(at(2)) || !e.LastSeen.Equal(at(5)) || strings.Join(e.Uses, "+") != "direct+implicit" {
		t.Fatalf("edge stats: %+v", *e)
	}

	// implicit: github holds appkey (from holds event) and pat (from inventory)
	if e := findEdge(g, "appkey", "coder", "supervisor > coder > mcp:github"); e == nil || e.Calls != 2 || e.Uses[0] != UseImplicit {
		t.Fatalf("appkey implicit edge: %+v", e)
	}
	if e := findEdge(g, "appkey", "reviewer", "reviewer > mcp:github"); e == nil || e.Calls != 1 {
		t.Fatalf("reviewer implicit edge: %+v", e)
	}
	// Lambda execution role reached via action group
	if e := findEdge(g, "role", "coder", "supervisor > coder > action:deploy"); e == nil || e.Uses[0] != UseImplicit {
		t.Fatalf("role edge: %+v", e)
	}
	// agent hop carrying a credential is a direct use by the delegator
	if e := findEdge(g, "pat", "supervisor", "supervisor"); e == nil || e.Uses[0] != UseDirect {
		t.Fatalf("supervisor edge: %+v", e)
	}
	// one edge per (nhi, agent, path)
	seen := map[[3]string]bool{}
	for _, e := range g.Edges {
		k := [3]string{e.NHI, e.Agent, e.Path}
		if seen[k] {
			t.Fatalf("duplicate edge %v", k)
		}
		seen[k] = true
	}
}

func TestBuildRisks(t *testing.T) {
	events, inv := labScenario()
	g := Build(events, Options{Inventory: inv})

	for _, want := range []struct{ kind, nhi, agents string }{
		{RiskPassthrough, "pat", "supervisor,coder"},
		{RiskShared, "pat", "coder,qa,reviewer,supervisor"},
		{RiskUnused, "stale", "coder"},
		{RiskUnwired, "pat", "qa"},
		{RiskUnwired, "pat", "supervisor"},
		{RiskUnwired, "appkey", "reviewer"},
	} {
		t.Run(want.kind+"/"+want.nhi+"/"+want.agents, func(t *testing.T) {
			if !hasRisk(g, want.kind, want.nhi, want.agents) {
				t.Errorf("missing risk %+v; risks: %+v", want, g.Risks)
			}
		})
	}
	if hasRisk(g, RiskUnwired, "pat", "coder") || hasRisk(g, RiskUnwired, "pat", "reviewer") {
		t.Error("wired agents must not be flagged")
	}
	if hasRisk(g, RiskUnwired, "role", "coder") {
		t.Error("NHIs absent from the inventory cannot be judged for wiring")
	}
}

func TestBuildWithoutInventoryAndCycles(t *testing.T) {
	events := []Event{
		{TS: at(0), Source: "s", Span: "a", ParentSpan: "b", Agent: "x", Kind: KindAgentInvoke, Target: "agent:x"},
		{TS: at(0), Source: "s", Span: "b", ParentSpan: "a", Agent: "y", Kind: KindAgentInvoke, Target: "agent:y"},
		{TS: at(1), Source: "s", Span: "c", ParentSpan: "a", Agent: "x", Kind: KindToolCall, Target: "mcp:m/t", NHI: "n"},
	}
	g := Build(events, Options{})
	if len(g.Edges) != 1 || g.Edges[0].Path != "y > x > mcp:m" {
		t.Fatalf("cycle handling: %+v", g.Edges)
	}
	if len(g.Risks) != 0 {
		t.Fatalf("no inventory, no risks expected: %+v", g.Risks)
	}
}

func TestValidate(t *testing.T) {
	bad := []Event{
		{Kind: KindToolCall, Source: "s", Agent: "a", Target: "t"},      // no ts
		{TS: t0, Kind: "weird", Source: "s"},                            // unknown kind
		{Kind: KindHolds, Source: "s", Target: "mcp:x"},                 // no nhi
		{TS: t0, Kind: KindAgentInvoke, Source: "s", Target: "agent:x"}, // no agent
		{TS: t0, Kind: KindSpan, Source: "s", Agent: "a"},               // no span
		{TS: t0, Kind: KindToolCall, Agent: "a", Target: "t"},           // no source
	}
	for i, e := range bad {
		if e.Validate() == nil {
			t.Errorf("case %d should be invalid: %+v", i, e)
		}
	}
	if err := (Event{TS: t0, Source: "s", Agent: "a", Kind: KindToolCall, Target: "t"}).Validate(); err != nil {
		t.Error(err)
	}
}

func TestWriteLineage(t *testing.T) {
	events, inv := labScenario()
	var buf bytes.Buffer
	if err := WriteLineage(&buf, Build(events, Options{Inventory: inv}), LabelsFrom(inv)); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"pat  (github-pat ghp_****(40))\n",
		"└── supervisor  [direct, 1 calls,",
		"    └── coder\n",
		"role\n└── supervisor\n    └── coder\n        └── action:deploy  [implicit, 1 calls",
		"appkey  (keyed-secret)\n",
		"        └── mcp:github  [direct+implicit, 2 calls, 2026-03-01T12:02:00Z .. 2026-03-01T12:05:00Z]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lineage missing %q:\n%s", want, out)
		}
	}
}

func TestWriteText(t *testing.T) {
	events, inv := labScenario()
	var buf bytes.Buffer
	if err := WriteText(&buf, Build(events, Options{Inventory: inv})); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "supervisor > coder > mcp:github") || !strings.Contains(buf.String(), RiskPassthrough) {
		t.Fatalf("text report:\n%s", buf.String())
	}
}
