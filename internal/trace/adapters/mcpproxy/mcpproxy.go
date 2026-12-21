// Package mcpproxy normalises events emitted by `nhi-probe proxy`.
package mcpproxy

import (
	"context"
	"io"
	"log/slog"
	"strings"

	"github.com/ItsOrganic/MCP-Sentinel/internal/proxy"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

type Adapter struct{}

func (Adapter) Name() string { return proxy.Source }

// Parse maps each proxied tools/call to tool_call events (one per credential
// carried on the call, or one without NHI), and credentials held by the server
// process (launch env/argv) to holds events.
func (a Adapter) Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(trace.Event)) error {
	held := map[[2]string]bool{}
	return trace.EachJSONLine(ctx, r, log, a.Name(), func(pe proxy.Event) {
		server := "mcp:" + pe.Server
		session := pe.Session
		if pe.TraceID != "" { // the caller's trace: join its span tree
			session = pe.TraceID
		}
		call := trace.Event{
			TS: pe.TS, Source: a.Name(), Session: session, Span: pe.Span,
			ParentSpan: pe.ParentSpan, Agent: pe.Client, Kind: trace.KindToolCall,
			Target: server + "/" + pe.Tool,
		}
		direct := 0
		for _, c := range pe.Credentials {
			if isHeld(c.Where) {
				if k := [2]string{server, c.NHI}; !held[k] {
					held[k] = true
					emit(trace.Event{TS: pe.TS, Source: a.Name(), Kind: trace.KindHolds,
						Target: server, NHI: c.NHI})
				}
				continue
			}
			e := call
			e.NHI = c.NHI
			emit(e)
			direct++
		}
		if direct == 0 {
			emit(call)
		}
	})
}

func isHeld(where string) bool {
	return strings.HasPrefix(where, "env:") || strings.HasPrefix(where, "launch-")
}
