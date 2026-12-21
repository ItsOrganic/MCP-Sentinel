// Package claudehooks captures and normalises Claude Code hook events.
//
// Claude Code runs hook commands with a JSON payload on stdin (session_id,
// hook_event_name, tool_name, tool_input, tool_use_id, and agent_id /
// agent_type when the hook fires inside a subagent). Payloads carry no
// timestamp and may contain secrets in tool_input, so Capture stamps, labels
// and redacts each payload before it is stored; Adapter reads those captures.
package claudehooks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

const (
	source = "claude-hooks"
	// DefaultAgent names the main Claude Code agent when the capture has no label.
	DefaultAgent = "claude-code"
	maxPayload   = 4 << 20
)

// Capture-only fields added to Claude Code's own payload.
const (
	fieldTS    = "ts"
	fieldAgent = "agent"
)

// Capture reads one hook payload from in, redacts secrets to markers, stamps
// it with ts and the main agent's label, drops tool_response (large, and not
// needed for tracing) and writes it to out as a single JSON line.
func Capture(in io.Reader, out io.Writer, agent string, set detect.Set, now time.Time) error {
	data, err := io.ReadAll(io.LimitReader(in, maxPayload+1))
	if err != nil {
		return fmt.Errorf("read hook payload: %w", err)
	}
	if len(data) > maxPayload {
		return fmt.Errorf("hook payload exceeds %d bytes", maxPayload)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		return fmt.Errorf("decode hook payload: %w", err)
	}
	delete(payload, "tool_response")
	red, _ := set.RedactJSON(payload).(map[string]any)
	red[fieldTS] = now.UTC().Format(time.RFC3339Nano)
	if agent != "" {
		red[fieldAgent] = agent
	}
	line, err := json.Marshal(red)
	if err != nil {
		return fmt.Errorf("encode capture: %w", err)
	}
	// One write per record keeps O_APPEND lines intact across concurrent hooks.
	if _, err := out.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write capture: %w", err)
	}
	return nil
}

// record is a captured hook payload.
type record struct {
	TS        time.Time      `json:"ts"`
	Agent     string         `json:"agent"`
	SessionID string         `json:"session_id"`
	Event     string         `json:"hook_event_name"`
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
	ToolUseID string         `json:"tool_use_id"`
	AgentID   string         `json:"agent_id"`
	AgentType string         `json:"agent_type"`
}

// Adapter normalises captures; Detectors find credentials in tool_input,
// including redaction markers.
type Adapter struct {
	Detectors detect.Set
}

func (Adapter) Name() string { return source }

// delegationTools are the Claude Code tools that start a subagent.
var delegationTools = map[string]bool{"Task": true, "Agent": true}

func (a Adapter) Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(trace.Event)) error {
	// A tool call fires PreToolUse and then PostToolUse; use Post only when
	// Pre was not captured, so each call is one event. Hooks append in firing
	// order, so the file can be streamed.
	pending := map[string]bool{} // tool_use_id with a Pre and no Post yet
	b := builder{invoked: map[string]bool{}, emit: emit}
	return trace.EachJSONLine(ctx, r, log, source, func(rec record) {
		if rec.SessionID == "" || rec.TS.IsZero() {
			log.Warn("skipping hook record without session_id or ts", "source", source, "event", rec.Event)
			return
		}
		main := rec.Agent
		if main == "" {
			main = DefaultAgent
		}
		self, selfSpan := b.agentOf(rec, main)

		switch rec.Event {
		case "SubagentStart", "SubagentStop":
			// agent_invoke for the subagent is emitted by agentOf.
		case "PreToolUse", "PostToolUse":
			if rec.ToolUseID != "" {
				if rec.Event == "PreToolUse" {
					pending[rec.ToolUseID] = true
				} else if pending[rec.ToolUseID] {
					delete(pending, rec.ToolUseID)
					return
				}
			}
			if delegationTools[rec.ToolName] {
				if sub, _ := rec.ToolInput["subagent_type"].(string); sub != "" {
					b.invoke(rec, sub, subSpan(rec.SessionID, sub), selfSpan)
				}
				return
			}
			b.toolCall(a.Detectors, rec, self, selfSpan)
		}
	})
}

type builder struct {
	emit    func(trace.Event)
	invoked map[string]bool
}

// agentOf returns the agent a record belongs to and its span, emitting the
// agent_invoke events for the main agent and any subagent on first sight.
func (b *builder) agentOf(rec record, main string) (string, string) {
	root := "cc:" + rec.SessionID
	b.invoke(rec, main, root, "")
	sub := rec.AgentType
	if sub == "" && rec.AgentID != "" {
		sub = "subagent-" + rec.AgentID
	}
	if sub == "" {
		return main, root
	}
	span := subSpan(rec.SessionID, sub)
	b.invoke(rec, sub, span, root)
	return sub, span
}

func subSpan(session, agent string) string { return "cc:" + session + ":" + agent }

func (b *builder) invoke(rec record, agent, span, parent string) {
	if b.invoked[span] {
		return
	}
	b.invoked[span] = true
	b.emit(trace.Event{TS: rec.TS, Source: source, Session: rec.SessionID,
		Span: span, ParentSpan: parent, Agent: agent, Kind: trace.KindAgentInvoke, Target: "agent:" + agent})
}

func (b *builder) toolCall(set detect.Set, rec record, agent, parent string) {
	span := ""
	if rec.ToolUseID != "" {
		span = "cc:" + rec.ToolUseID
	}
	call := trace.Event{TS: rec.TS, Source: source, Session: rec.SessionID, Span: span,
		ParentSpan: parent, Agent: agent, Kind: trace.KindToolCall, Target: trace.ToolTarget(rec.ToolName, "")}
	ids := map[string]bool{}
	set.WalkJSON("", map[string]any(rec.ToolInput), func(_ string, f detect.Finding) { ids[f.Fingerprint().ID] = true })
	if len(ids) == 0 {
		b.emit(call)
		return
	}
	for _, id := range sortedKeys(ids) {
		e := call
		e.NHI = id
		b.emit(e)
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
