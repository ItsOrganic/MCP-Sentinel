// Package cursor parses Cursor's global and project mcp.json files.
package cursor

import (
	"path/filepath"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
)

type Platform struct{}

func (Platform) Name() string { return "cursor" }

func (Platform) Locate(env agentcfg.Env) []string {
	return []string{
		filepath.Join(env.Home, ".cursor", "mcp.json"),
		filepath.Join(env.Cwd, ".cursor", "mcp.json"),
	}
}

func (Platform) Parse(data []byte) ([]agentcfg.Server, error) {
	return agentcfg.ParseMCPServersKey(data, "mcpServers", "")
}
