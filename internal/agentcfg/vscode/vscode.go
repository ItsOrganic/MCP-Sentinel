// Package vscode parses VS Code (Copilot agent mode) MCP config: workspace
// .vscode/mcp.json, which keys servers under "servers" and allows comments.
package vscode

import (
	"path/filepath"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
)

type Platform struct{}

func (Platform) Name() string { return "vscode" }

func (Platform) Locate(env agentcfg.Env) []string {
	return []string{filepath.Join(env.Cwd, ".vscode", "mcp.json")}
}

func (Platform) Parse(data []byte) ([]agentcfg.Server, error) {
	return agentcfg.ParseMCPServersKey(data, "servers", "workspace")
}
