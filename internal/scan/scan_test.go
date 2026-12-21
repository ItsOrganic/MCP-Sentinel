package scan

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/claudecode"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/cursor"
	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
)

var (
	ghp   = "ghp_" + strings.Repeat("Q7", 18)
	slack = "xoxb-1111111111-abcdefghijkl"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func quietScanner() Scanner {
	return Scanner{Detectors: detect.Default(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestScanDeduplicatesAcrossAgents(t *testing.T) {
	dir := t.TempDir()
	coder := write(t, dir, "coder.json", `{"mcpServers": {
	  "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "`+ghp+`"}},
	  "slack": {"url": "https://slack.example/mcp", "headers": {"Authorization": "Bearer `+slack+`"}}}}`)
	reviewer := write(t, dir, "reviewer.json", `{"mcpServers": {
	  "gh": {"command": "gh-mcp", "args": ["--token", "`+ghp+`"]},
	  "safe": {"command": "x", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}}`)
	broken := write(t, dir, "broken.json", `{not json`)

	inv, _ := quietScanner().Scan(context.Background(), []Target{
		{Agent: "coder", Platform: claudecode.Platform{}, Path: coder},
		{Agent: "reviewer", Platform: cursor.Platform{}, Path: reviewer},
		{Agent: "ghost", Platform: cursor.Platform{}, Path: filepath.Join(dir, "missing.json")},
		{Agent: "broken", Platform: cursor.Platform{}, Path: broken},
	})

	if len(inv.NHIs) != 2 {
		t.Fatalf("want 2 distinct NHIs, got %d: %+v", len(inv.NHIs), inv.NHIs)
	}
	var gh *NHI
	for i := range inv.NHIs {
		if inv.NHIs[i].Detector == "github-pat" {
			gh = &inv.NHIs[i]
		}
	}
	if gh == nil || len(gh.Wiring) != 2 {
		t.Fatalf("github PAT should be wired twice: %+v", gh)
	}
	if gh.Wiring[0].Agent != "coder" || gh.Wiring[0].Location != "env:GITHUB_PERSONAL_ACCESS_TOKEN" ||
		gh.Wiring[1].Agent != "reviewer" || gh.Wiring[1].Server != "gh" || gh.Wiring[1].Location != "arg[1]" {
		t.Fatalf("unexpected wiring: %+v", gh.Wiring)
	}

	if len(inv.Files) != 3 { // missing file is skipped, broken one reported
		t.Fatalf("files: %+v", inv.Files)
	}
	if inv.Files[2].Error == "" {
		t.Fatal("malformed config should be reported")
	}

	holdings := inv.Holdings()
	if len(holdings["mcp:github"]) != 1 || len(holdings["mcp:slack"]) != 1 || len(holdings["mcp:gh"]) != 1 {
		t.Fatalf("holdings: %v", holdings)
	}
	if w := inv.WiredAgents()[gh.ID]; !w["coder"] || !w["reviewer"] {
		t.Fatalf("wired agents: %v", w)
	}
}

func TestInventoryNeverContainsRawSecrets(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "c.json", `{"mcpServers": {"s": {"url": "https://u:`+slack+`@h/mcp?api_key=querysecret123",
	  "env": {"A": "`+ghp+`"}, "headers": {"X-Api-Key": "headersecret1"}}}}`)
	inv, _ := quietScanner().Scan(context.Background(), []Target{{Agent: "a", Platform: cursor.Platform{}, Path: p}})
	out, _ := json.Marshal(inv)
	for _, s := range []string{ghp, slack, "querysecret123", "headersecret1"} {
		if strings.Contains(string(out), s) {
			t.Fatalf("inventory leaks %q", s)
		}
	}
	if len(inv.NHIs) != 4 {
		t.Fatalf("want 4 NHIs (env, header, userinfo, query), got %+v", inv.NHIs)
	}
}

func TestScanBedrockIdentities(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "bundle.json", `{"agent": {"agentName": "supervisor", "agentResourceRoleArn": "arn:aws:iam::1:role/agent-role"},
	  "actionGroups": [{"actionGroupName": "deploy", "actionGroupExecutor": {"lambda": "arn:aws:lambda:r:1:function:deploy"}}],
	  "functions": [{"FunctionArn": "arn:aws:lambda:r:1:function:deploy", "Role": "arn:aws:iam::1:role/deploy-exec"}]}`)
	plat, _ := platformsByName("bedrock")
	inv, err := quietScanner().Scan(context.Background(), []Target{{Agent: "supervisor", Platform: plat, Path: p}})
	if err != nil {
		t.Fatal(err)
	}
	h := inv.Holdings()
	if len(h["agent:supervisor"]) != 1 || len(h["action:deploy"]) != 1 {
		t.Fatalf("holdings: %v", h)
	}
	for _, n := range inv.NHIs {
		if n.Detector != "aws-iam-role" || strings.Contains(n.Redacted, "deploy-exec") {
			t.Fatalf("role NHI: %+v", n)
		}
	}
}

func TestScanStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	p := write(t, dir, "c.json", `{"mcpServers": {}}`)
	inv, err := quietScanner().Scan(ctx, []Target{{Agent: "a", Platform: cursor.Platform{}, Path: p}})
	if err == nil || len(inv.Files) != 0 {
		t.Fatalf("want cancellation, got %v %+v", err, inv)
	}
}
