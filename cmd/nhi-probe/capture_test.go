package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

func TestRedactCommand(t *testing.T) {
	in := `{"params":[{"name":"token","value":"` + pat + `"}],"big":12345678901234567890}` + "\n" +
		`{"auth":"Bearer ` + slack + `"}`
	out, stderr, code := runCLI(t, in, "redact")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	assertNoSecrets(t, "redact output", out)
	if strings.Count(out, "\n") != 2 || !strings.Contains(out, nhi.Marker(pat)) || !strings.Contains(out, "12345678901234567890") {
		t.Fatalf("output:\n%s", out)
	}
	if _, _, code := runCLI(t, "{broken", "redact"); code != 1 {
		t.Fatalf("broken input: exit %d", code)
	}
}

func TestHookCommandNeverFailsTheAgent(t *testing.T) {
	out, _, code := runCLI(t, "not json", "hook", "-out", filepath.Join(t.TempDir(), "h.jsonl"))
	if code != 0 || out != "" {
		t.Fatalf("hook must exit 0 silently, got %d %q", code, out)
	}
	if _, _, code := runCLI(t, "{}", "hook"); code != 0 {
		t.Fatal("missing -out must not fail the agent")
	}
}

// TestHooksAndProxyCorrelate: Claude Code (coder) delegates to a reviewer
// subagent which calls GitHub through the proxy. Hooks know the chain, the
// proxy knows the credentials; trace must join them into one call.
func TestHooksAndProxyCorrelate(t *testing.T) {
	if _, err := exec.LookPath("cat"); err != nil {
		t.Skip("needs cat as a stand-in stdio MCP server")
	}
	dir := t.TempDir()
	hooks := filepath.Join(dir, "hooks.jsonl")
	for _, p := range []string{
		`{"session_id":"cs1","hook_event_name":"PreToolUse","tool_name":"Task","tool_use_id":"toolu_t","tool_input":{"subagent_type":"reviewer"}}`,
		`{"session_id":"cs1","hook_event_name":"PreToolUse","tool_name":"mcp__github__get_me","tool_use_id":"toolu_1","agent_id":"ag1","agent_type":"reviewer","tool_input":{}}`,
	} {
		if _, stderr, _ := runCLI(t, p, "hook", "-out", hooks, "-agent", "coder"); stderr != "" {
			t.Fatalf("hook: %s", stderr)
		}
	}

	events := filepath.Join(dir, "proxy.jsonl")
	t.Setenv("GITHUB_PERSONAL_ACCESS_TOKEN", pat)
	session := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}` + "\n" +
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_me","arguments":{}}}` + "\n"
	if _, stderr, code := runCLI(t, session, "proxy", "-server", "github", "-client", "coder", "-events", events, "--", "cat"); code != 0 {
		t.Fatalf("proxy: %s", stderr)
	}

	out, stderr, code := runCLI(t, "", "trace", "-json", "-input", "claude-hooks="+hooks, "-input", "mcp-proxy="+events)
	if code != 0 {
		t.Fatalf("trace: %s", stderr)
	}
	var g trace.Graph
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		t.Fatal(err)
	}
	var hit *trace.Edge
	for i, e := range g.Edges {
		if e.NHI == nhi.ID(pat) {
			hit = &g.Edges[i]
		}
	}
	if hit == nil || hit.Agent != "reviewer" || hit.Path != "coder > reviewer > mcp:github" || hit.Calls != 1 {
		t.Fatalf("want the proxy call attributed to the reviewer subagent, got %+v", g.Edges)
	}
	data, _ := os.ReadFile(hooks)
	assertNoSecrets(t, "hook capture", string(data))
}
