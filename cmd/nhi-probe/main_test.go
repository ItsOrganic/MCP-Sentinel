package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

var (
	pat   = "ghp_" + strings.Repeat("L4b", 12)
	slack = "xoxb-2222222222-labslacktoken"
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
	return out.String(), errOut.String(), code
}

func assertNoSecrets(t *testing.T, what, s string) {
	t.Helper()
	for _, secret := range []string{pat, slack} {
		if strings.Contains(s, secret) {
			t.Fatalf("%s leaks a raw secret", what)
		}
	}
}

// TestEndToEnd drives scan -> proxy -> trace over one lab scenario:
// supervisor delegates to coder (OTel), coder calls GitHub through the stdio
// proxy, a Bedrock qa agent uses the PAT directly, and reviewer reaches GitHub.
func TestEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("cat"); err != nil {
		t.Skip("needs cat as a stand-in stdio MCP server")
	}
	dir := t.TempDir()

	// --- scan
	coderCfg := writeFile(t, dir, "coder/.mcp.json", `{"mcpServers": {
	  "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "`+pat+`"}},
	  "slack": {"command": "npx", "env": {"SLACK_BOT_TOKEN": "`+slack+`"}}}}`)
	reviewerCfg := writeFile(t, dir, "reviewer/mcp.json", `{"mcpServers": {"github": {"url": "https://api.githubcopilot.com/mcp/", "headers": {"Authorization": "Bearer `+pat+`"}}}}`)
	inv := filepath.Join(dir, "inventory.json")
	out, stderr, code := runCLI(t, "", "scan", "-no-discover", "-out", inv,
		"-agent", "coder=claude-code:"+coderCfg, "-agent", "reviewer=cursor:"+reviewerCfg)
	if code != 0 {
		t.Fatalf("scan exit %d: %s", code, stderr)
	}
	assertNoSecrets(t, "scan output", out)
	if !strings.Contains(out, "2 distinct NHIs") || !strings.Contains(out, nhi.ID(pat)) {
		t.Fatalf("scan output:\n%s", out)
	}
	invData, _ := os.ReadFile(inv)
	assertNoSecrets(t, "inventory", string(invData))

	// --- proxy (stdio): cat echoes requests back, standing in for the server
	events := filepath.Join(dir, "proxy.jsonl")
	t.Setenv("GITHUB_PERSONAL_ACCESS_TOKEN", pat)
	session := strings.Join([]string{
		`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"clientInfo":{"name":"coder"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_issue","arguments":{"title":"t","token":"` + pat + `"},"_meta":{"traceparent":"00-0af7651916cd43dd8448eb211c80319c-00000000000000c2-01"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_issues","arguments":{},"_meta":{"traceparent":"00-0af7651916cd43dd8448eb211c80319c-00000000000000c2-01"}}}`,
	}, "\n") + "\n"
	out, stderr, code = runCLI(t, session, "proxy", "-server", "github", "-events", events, "--", "cat")
	if code != 0 {
		t.Fatalf("proxy exit %d: %s", code, stderr)
	}
	if out != session {
		t.Fatalf("proxy altered the protocol stream")
	}
	evData, _ := os.ReadFile(events)
	assertNoSecrets(t, "proxy events", string(evData))
	if n := strings.Count(string(evData), "\n"); n != 2 {
		t.Fatalf("want 2 proxy events, got %d:\n%s", n, evData)
	}

	// --- local source: OTel (supervisor hands the PAT to coder; reviewer run)
	otelFile := writeFile(t, dir, "otel.json", `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"lab"}}]},"scopeSpans":[{"spans":[
	 {"traceId":"0af7651916cd43dd8448eb211c80319c","spanId":"00000000000000a1","startTimeUnixNano":"1772366400000000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"invoke_agent"}},{"key":"gen_ai.agent.name","value":{"stringValue":"supervisor"}},{"key":"handoff.token","value":{"stringValue":"`+pat+`"}}]},
	 {"traceId":"0af7651916cd43dd8448eb211c80319c","spanId":"00000000000000c2","parentSpanId":"00000000000000a1","startTimeUnixNano":"1772366401000000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"invoke_agent"}},{"key":"gen_ai.agent.name","value":{"stringValue":"coder"}}]},
	 {"traceId":"1111","spanId":"00000000000000r1","startTimeUnixNano":"1772366402000000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}},{"key":"gen_ai.agent.name","value":{"stringValue":"reviewer"}},{"key":"gen_ai.tool.name","value":{"stringValue":"mcp__github__get_pr"}}]}
	]}]}]}`)

	// --- cloud source: Bedrock multi-agent trace (qa passes the PAT itself)
	bedrockFile := writeFile(t, dir, "bedrock.jsonl",
		`{"agentId":"SUP","agentAliasId":"SA","sessionId":"s-91","eventTime":"2026-03-01T12:00:00Z","callerChain":[{"agentAliasArn":"arn:aws:bedrock:us-east-1:1:agent-alias/SUP/SA"}],"trace":{"orchestrationTrace":{"invocationInput":{"traceId":"t-1","invocationType":"AGENT_COLLABORATOR","agentCollaboratorInvocationInput":{"agentCollaboratorName":"qa","agentCollaboratorAliasArn":"arn:aws:bedrock:us-east-1:1:agent-alias/QA/QA1"}}}}}`+"\n"+
			`{"agentId":"QA","agentAliasId":"QA1","sessionId":"s-91","eventTime":"2026-03-01T12:00:03Z","collaboratorName":"qa","callerChain":[{"agentAliasArn":"arn:aws:bedrock:us-east-1:1:agent-alias/SUP/SA"},{"agentAliasArn":"arn:aws:bedrock:us-east-1:1:agent-alias/QA/QA1"}],"trace":{"orchestrationTrace":{"invocationInput":{"traceId":"t-2","invocationType":"ACTION_GROUP","actionGroupInvocationInput":{"actionGroupName":"github","function":"get_pr","parameters":[{"name":"token","value":"`+pat+`"}]}}}}}`+"\n")

	// --- trace
	traceArgs := []string{"trace", "-inventory", inv,
		"-input", "mcp-proxy=" + events, "-input", "otel=" + otelFile, "-input", "bedrock-trace=" + bedrockFile}

	out, stderr, code = runCLI(t, "", append(traceArgs, "-json")...)
	if code != 0 {
		t.Fatalf("trace exit %d: %s", code, stderr)
	}
	assertNoSecrets(t, "trace json", out)
	var g trace.Graph
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		t.Fatal(err)
	}
	id := nhi.ID(pat)
	edges := map[string]trace.Edge{}
	for _, e := range g.Edges {
		if e.NHI == id {
			edges[e.Agent+"|"+e.Path] = e
		}
	}
	coder, ok := edges["coder|supervisor > coder > mcp:github"]
	if !ok || coder.Calls != 2 || strings.Join(coder.Uses, "+") != "direct+implicit" {
		t.Fatalf("coder edge: %+v\nall: %+v", coder, g.Edges)
	}
	if e, ok := edges["qa|agent/SUP > qa > action:github"]; !ok || e.Uses[0] != "direct" {
		t.Fatalf("qa edge missing: %+v", g.Edges)
	}
	if e, ok := edges["reviewer|reviewer > mcp:github"]; !ok || e.Uses[0] != "implicit" {
		t.Fatalf("reviewer edge missing: %+v", g.Edges)
	}

	risks := map[string]bool{}
	for _, r := range g.Risks {
		risks[r.Kind+"|"+r.NHI+"|"+strings.Join(r.Agents, ",")] = true
	}
	for _, want := range []string{
		"token_passthrough|" + id + "|supervisor,coder",
		"shared_nhi|" + id + "|coder,qa,reviewer,supervisor",
		"unwired_use|" + id + "|supervisor",
		"unused_nhi|" + nhi.ID(slack) + "|coder",
		"unwired_use|" + id + "|qa",
	} {
		if !risks[want] {
			t.Errorf("missing risk %s; got %v", want, risks)
		}
	}

	out, _, code = runCLI(t, "", append(traceArgs, "-lineage")...)
	if code != 0 || !strings.Contains(out, "└── supervisor  [direct, 1 calls,") ||
		!strings.Contains(out, "    └── coder\n        └── mcp:github  [direct+implicit, 2 calls,") {
		t.Fatalf("lineage:\n%s", out)
	}
	assertNoSecrets(t, "lineage", out)
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"trace"},
		{"trace", "-input", "nosuch=x"},
		{"proxy"},
		{"proxy", "-server", "s", "-listen", ":0"},
		{"scan", "-agent", "bad-spec"},
		{"scan", "-agent", "a=unknown:/x"},
	} {
		if _, _, code := runCLI(t, "", args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
