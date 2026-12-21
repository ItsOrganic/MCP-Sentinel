package scan

import (
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg/bedrock"
)

// platformsByName avoids importing internal/platforms (which imports scan's
// dependencies) from scan's tests.
func platformsByName(name string) (agentcfg.Platform, bool) {
	if name == "bedrock" {
		return bedrock.Platform{}, true
	}
	return nil, false
}
