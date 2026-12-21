// Package claudedesktop parses Claude Desktop's claude_desktop_config.json.
package claudedesktop

import (
	"path/filepath"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
)

type Platform struct{}

func (Platform) Name() string { return "claude-desktop" }

func (Platform) Locate(env agentcfg.Env) []string {
	const file = "claude_desktop_config.json"
	switch env.GOOS {
	case "darwin":
		return []string{filepath.Join(env.Home, "Library", "Application Support", "Claude", file)}
	case "windows":
		return []string{filepath.Join(env.Home, "AppData", "Roaming", "Claude", file)}
	default:
		return []string{filepath.Join(env.Home, ".config", "Claude", file)}
	}
}

func (Platform) Parse(data []byte) ([]agentcfg.Server, error) {
	return agentcfg.ParseMCPServersKey(data, "mcpServers", "user")
}
