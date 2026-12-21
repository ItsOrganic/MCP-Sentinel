package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/claudecode"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/cursor"
	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

func TestConfigPlatform(t *testing.T) {
	ps := []agentcfg.Platform{claudecode.Platform{}, cursor.Platform{}}
	tests := []struct {
		path, want string
	}{
		{"/repo/.mcp.json", "claude-code"},
		{"/home/u/.claude.json", "claude-code"},
		{"/repo/.cursor/mcp.json", "cursor"},
		{"/repo/mcp.json", ""},
		{"/repo/.vscode/mcp.json", ""}, // vscode not in ps
		{"/repo/claude_desktop_config.json", ""},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			p, ok := ConfigPlatform(tt.path, ps)
			got := ""
			if ok {
				got = p.Name()
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func treeFixture(t *testing.T) string {
	root := t.TempDir()
	for i := 0; i < 30; i++ {
		dir := filepath.Join(root, fmt.Sprintf("repo%02d", i), "src")
		os.MkdirAll(dir, 0o700)
		write(t, dir, "main.go", fmt.Sprintf("package main\n\n// line 3\nvar tok = %q\n", ghp))
		write(t, dir, "notes.txt", "nothing here\n")
		write(t, dir, "blob.bin", "\x00\x01"+slack)
	}
	write(t, filepath.Join(root, "repo00"), ".mcp.json",
		`{"mcpServers":{"slack":{"command":"x","env":{"SLACK_BOT_TOKEN":"`+slack+`"}}}}`)
	git := filepath.Join(root, "repo01", ".git")
	os.MkdirAll(git, 0o700)
	write(t, git, "config", slack)
	return root
}

func TestScanTrees(t *testing.T) {
	root := treeFixture(t)
	opt := TreeOptions{Platforms: []agentcfg.Platform{claudecode.Platform{}}, Raw: detect.Set(detect.Signatures)}
	var want []byte
	for _, workers := range []int{1, 2, 8, 16} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			opt.Workers, opt.Queue = workers, 1
			inv, st, err := quietScanner().ScanTrees(context.Background(), []string{root}, opt)
			if err != nil {
				t.Fatal(err)
			}
			if st.Configs != 1 || st.Exposures != 30 || st.Skipped != 30 {
				t.Fatalf("stats %+v", st)
			}
			if len(inv.NHIs) != 1 || inv.NHIs[0].ID != nhi.ID(slack) || inv.NHIs[0].Wiring[0].Location != "env:SLACK_BOT_TOKEN" {
				t.Fatalf("config NHIs: %+v", inv.NHIs)
			}
			if e := inv.Exposures[0]; e.ID != nhi.ID(ghp) || e.Line != 4 || e.Detector != "github-pat" {
				t.Fatalf("exposure: %+v", e)
			}
			inv.GeneratedAt = inv.GeneratedAt.Truncate(0)
			got, _ := json.Marshal(struct{ N, E any }{inv.NHIs, inv.Exposures})
			if want == nil {
				want = got
			} else if string(got) != string(want) {
				t.Fatal("output depends on worker count")
			}
		})
	}
}

func TestScanTreesCancelled(t *testing.T) {
	root := treeFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := quietScanner().ScanTrees(ctx, []string{root}, TreeOptions{Raw: detect.Set(detect.Signatures), Workers: 4})
	if err != context.Canceled {
		t.Fatalf("err = %v", err)
	}
}
