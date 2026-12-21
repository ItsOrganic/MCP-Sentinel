// Package platforms is the registry of supported agent platforms. Add a new
// platform package here to make scan discover it.
package platforms

import (
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/bedrock"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/claudecode"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/claudedesktop"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/cursor"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/vscode"
)

// All returns every supported platform.
func All() []agentcfg.Platform {
	return []agentcfg.Platform{
		claudecode.Platform{},
		claudedesktop.Platform{},
		cursor.Platform{},
		vscode.Platform{},
		bedrock.Platform{},
	}
}

// ByName looks a platform up by its Name.
func ByName(name string) (agentcfg.Platform, bool) {
	for _, p := range All() {
		if p.Name() == name {
			return p, true
		}
	}
	return nil, false
}
