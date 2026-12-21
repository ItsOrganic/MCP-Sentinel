package agentcfg

import (
	"encoding/json"
	"fmt"
	"sort"
)

// serverJSON is the de facto MCP server entry shared by Claude, Cursor and
// VS Code configs.
type serverJSON struct {
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
	URL       string            `json:"url"`
	ServerURL string            `json:"serverUrl"`
	Headers   map[string]string `json:"headers"`
}

// DecodeServers converts a {"name": {command,args,env,url,headers}} object into
// Servers sorted by name. A malformed entry fails the whole object so that a
// broken config is reported instead of silently half-scanned.
func DecodeServers(raw map[string]json.RawMessage, scope string) ([]Server, error) {
	names := make([]string, 0, len(raw))
	for n := range raw {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]Server, 0, len(raw))
	for _, n := range names {
		var s serverJSON
		if err := json.Unmarshal(raw[n], &s); err != nil {
			return nil, fmt.Errorf("server %q: %w", n, err)
		}
		url := s.URL
		if url == "" {
			url = s.ServerURL
		}
		out = append(out, Server{
			Name: n, Scope: scope, Command: s.Command, Args: s.Args,
			Env: s.Env, URL: url, Headers: s.Headers,
		})
	}
	return out, nil
}

// ParseMCPServersKey parses a file whose servers live under the given
// top-level key (e.g. "mcpServers" or "servers"). JSONC is accepted.
func ParseMCPServersKey(data []byte, key, scope string) ([]Server, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(StripJSONC(data), &doc); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	var servers map[string]json.RawMessage
	if raw, ok := doc[key]; ok {
		if err := json.Unmarshal(raw, &servers); err != nil {
			return nil, fmt.Errorf("decode %s: %w", key, err)
		}
	}
	return DecodeServers(servers, scope)
}
