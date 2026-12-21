// Package claudecode parses Claude Code MCP configuration: the user-level
// ~/.claude.json (global and per-project servers) and project .mcp.json files.
package claudecode

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
)

type Platform struct{}

func (Platform) Name() string { return "claude-code" }

func (Platform) Locate(env agentcfg.Env) []string {
	return []string{
		filepath.Join(env.Home, ".claude.json"),
		filepath.Join(env.Cwd, ".mcp.json"),
	}
}

type document struct {
	MCPServers map[string]json.RawMessage `json:"mcpServers"`
	Projects   map[string]struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	} `json:"projects"`
}

func (Platform) Parse(data []byte) ([]agentcfg.Server, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode claude config: %w", err)
	}
	out, err := agentcfg.DecodeServers(doc.MCPServers, "user")
	if err != nil {
		return nil, err
	}
	projects := make([]string, 0, len(doc.Projects))
	for p := range doc.Projects {
		projects = append(projects, p)
	}
	sort.Strings(projects)
	for _, p := range projects {
		s, err := agentcfg.DecodeServers(doc.Projects[p].MCPServers, "project:"+p)
		if err != nil {
			return nil, fmt.Errorf("project %q: %w", p, err)
		}
		out = append(out, s...)
	}
	return out, nil
}
