// Package adapters is the registry of trace source adapters.
package adapters

import (
	"sort"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters/bedrock"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters/claudehooks"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters/mcpproxy"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters/native"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters/openaiagents"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters/otel"
)

// All returns every adapter keyed by source name.
func All(d detect.Set) map[string]trace.Adapter {
	m := map[string]trace.Adapter{}
	for _, a := range []trace.Adapter{
		mcpproxy.Adapter{},
		bedrock.Adapter{Detectors: d},
		otel.Adapter{Detectors: d},
		claudehooks.Adapter{Detectors: d},
		openaiagents.Adapter{Detectors: d},
		native.Adapter{},
	} {
		m[a.Name()] = a
	}
	return m
}

// Names lists the registered source names, sorted.
func Names(m map[string]trace.Adapter) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
