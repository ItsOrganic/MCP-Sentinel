package platforms

import (
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
)

// TestEveryPlatformParses checks each registered platform against the config
// shape its agent documents, and against malformed input.
func TestEveryPlatformParses(t *testing.T) {
	mcpServers := `{"mcpServers": {"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "x"}},
	                               "remote": {"url": "https://example.com/mcp", "headers": {"Authorization": "Bearer y"}}}}`
	tests := []struct {
		platform string
		config   string
		servers  []string // sorted names; nil means a parse error is expected
	}{
		{"claude-code", mcpServers, []string{"github", "remote"}},
		{"claude-code", `{"projects": {"/p": {"mcpServers": {"local": {"command": "x"}}}}}`, []string{"local"}},
		{"claude-code", `{`, nil},
		{"claude-desktop", mcpServers, []string{"github", "remote"}},
		{"claude-desktop", `[]`, nil},
		{"cursor", mcpServers, []string{"github", "remote"}},
		{"cursor", `not json`, nil},
		{"vscode", `{
		  // VS Code allows comments and trailing commas
		  "servers": {"github": {"type": "http", "url": "https://api.githubcopilot.com/mcp/",},},
		}`, []string{"github"}},
		{"vscode", `{"servers": 3}`, nil},
		{"bedrock", `{"agent": {"agentName": "a"}, "actionGroups": [42]}`, nil},
	}
	for _, tt := range tests {
		name := tt.platform + "/ok"
		if tt.servers == nil {
			name = tt.platform + "/malformed"
		}
		t.Run(name, func(t *testing.T) {
			p, ok := ByName(tt.platform)
			if !ok {
				t.Fatalf("platform %q not registered", tt.platform)
			}
			got, err := p.Parse([]byte(tt.config))
			if tt.servers == nil {
				if err == nil {
					t.Fatalf("want error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if names := serverNames(got); names != strings.Join(tt.servers, ",") {
				t.Fatalf("servers = %s, want %v", names, tt.servers)
			}
		})
	}
}

func serverNames(ss []agentcfg.Server) string {
	var names []string
	for _, s := range ss {
		names = append(names, s.Name)
	}
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return strings.Join(names, ",")
}

func TestNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range All() {
		if seen[p.Name()] {
			t.Fatalf("duplicate platform %q", p.Name())
		}
		seen[p.Name()] = true
	}
}
