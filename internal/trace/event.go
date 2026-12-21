// Package trace builds an NHI consumption graph from normalised events
// collected by per-source adapters.
package trace

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// Event kinds.
const (
	// KindToolCall is an agent invoking a tool, MCP server or action group.
	KindToolCall = "tool_call"
	// KindAgentInvoke is an agent being run, possibly delegated to by the
	// agent of its parent span. Target is "agent:<name>".
	KindAgentInvoke = "agent_invoke"
	// KindHolds declares that Target holds NHI at rest (MCP launch env,
	// Lambda execution role); it is not a call.
	KindHolds = "holds"
	// KindSpan is a structural span (e.g. an LLM turn) that only links
	// parent and child spans so delegation chains stay connected.
	KindSpan = "span"
)

// Event is the normalised record every adapter produces.
type Event struct {
	TS         time.Time `json:"ts"`
	Source     string    `json:"source"`
	Session    string    `json:"session,omitempty"`
	Span       string    `json:"span,omitempty"`
	ParentSpan string    `json:"parent_span,omitempty"`
	Agent      string    `json:"agent,omitempty"`
	Kind       string    `json:"kind"`
	Target     string    `json:"target,omitempty"`
	NHI        string    `json:"nhi,omitempty"`
}

// Validate checks the fields the graph depends on.
func (e Event) Validate() error {
	var errs []error
	if e.Source == "" {
		errs = append(errs, errors.New("missing source"))
	}
	switch e.Kind {
	case KindToolCall, KindAgentInvoke:
		if e.TS.IsZero() {
			errs = append(errs, errors.New("missing ts"))
		}
		if e.Agent == "" {
			errs = append(errs, errors.New("missing agent"))
		}
		if e.Target == "" {
			errs = append(errs, errors.New("missing target"))
		}
	case KindHolds:
		if e.Target == "" || e.NHI == "" {
			errs = append(errs, errors.New("holds needs target and nhi"))
		}
	case KindSpan:
		if e.Span == "" {
			errs = append(errs, errors.New("span event needs span"))
		}
	default:
		errs = append(errs, errors.New("unknown kind "+strconv.Quote(e.Kind)))
	}
	return errors.Join(errs...)
}

// Resource reduces a target to the resource that can hold credentials:
// "mcp:github/create_issue" -> "mcp:github".
func Resource(target string) string {
	if i := strings.IndexByte(target, '/'); i >= 0 {
		return target[:i]
	}
	return target
}

// ToolTarget maps a tool name to a target. MCP tools named the way Claude Code
// and the GenAI conventions do ("mcp__github__create_issue"), or with an
// explicit server, become "mcp:<server>/<tool>"; anything else is "tool:<name>".
func ToolTarget(tool, server string) string {
	if server != "" {
		return "mcp:" + server + "/" + tool
	}
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		if srv, t, ok := strings.Cut(rest, "__"); ok && srv != "" {
			return "mcp:" + srv + "/" + t
		}
	}
	return "tool:" + tool
}
