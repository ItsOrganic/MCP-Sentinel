// Package bedrock normalises Amazon Bedrock Agents traces: the TracePart
// records streamed by InvokeAgent with enableTrace, one JSON object per line,
// including multi-agent collaboration callerChain. Each line may be the bare
// TracePart or the stream event wrapping it ({"trace": {...}}), as boto3 and
// the AWS SDKs yield it; eventTime may be RFC 3339 or Python's str(datetime).
package bedrock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

const source = "bedrock-trace"

// Adapter parses Bedrock traces; Detectors find credentials passed as
// action-group parameters (direct use).
type Adapter struct {
	Detectors detect.Set
}

func (Adapter) Name() string { return source }

type tracePart struct {
	AgentID          string     `json:"agentId"`
	AgentAliasID     string     `json:"agentAliasId"`
	SessionID        string     `json:"sessionId"`
	EventTime        trace.Time `json:"eventTime"`
	CollaboratorName string     `json:"collaboratorName"`
	CallerChain      []struct {
		AgentAliasArn string `json:"agentAliasArn"`
	} `json:"callerChain"`
	Trace struct {
		Orchestration *struct {
			InvocationInput *invocationInput `json:"invocationInput"`
		} `json:"orchestrationTrace"`
	} `json:"trace"`
}

type invocationInput struct {
	TraceID        string `json:"traceId"`
	InvocationType string `json:"invocationType"`
	ActionGroup    *struct {
		ActionGroupName string          `json:"actionGroupName"`
		Function        string          `json:"function"`
		APIPath         string          `json:"apiPath"`
		Parameters      []param         `json:"parameters"`
		RequestBody     json.RawMessage `json:"requestBody"`
	} `json:"actionGroupInvocationInput"`
	Collaborator *struct {
		Name     string `json:"agentCollaboratorName"`
		AliasArn string `json:"agentCollaboratorAliasArn"`
	} `json:"agentCollaboratorInvocationInput"`
	KnowledgeBase *struct {
		KnowledgeBaseID string `json:"knowledgeBaseId"`
	} `json:"knowledgeBaseLookupInput"`
}

type param struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Parse makes two passes: the first learns agent names from collaborator
// invocations and collaboratorName, the second emits events.
func (a Adapter) Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(trace.Event)) error {
	var parts []tracePart
	err := trace.EachJSONLine(ctx, r, log, source, func(raw json.RawMessage) {
		p, err := decodePart(raw)
		if err != nil {
			log.Warn("skipping undecodable trace part", "source", source, "err", trace.SafeError(err))
			return
		}
		parts = append(parts, p)
	})
	if err != nil {
		return err
	}

	names := map[string]string{} // alias ARN -> agent name
	for _, p := range parts {
		chain := aliasChain(p)
		if p.CollaboratorName != "" && len(chain) > 1 {
			names[chain[len(chain)-1]] = p.CollaboratorName
		}
		if in := invocation(p); in != nil && in.Collaborator != nil && in.Collaborator.AliasArn != "" {
			names[in.Collaborator.AliasArn] = in.Collaborator.Name
		}
	}
	name := func(arn string) string {
		if n := names[arn]; n != "" {
			return n
		}
		return agentIDFromArn(arn)
	}

	invoked := map[string]bool{}
	for _, p := range parts {
		if p.EventTime.IsZero() {
			log.Warn("skipping trace without eventTime", "source", source, "session", p.SessionID)
			continue
		}
		chain := aliasChain(p)
		// One agent_invoke per hop, so tool calls chain back to the supervisor.
		for i := range chain {
			span := hopSpan(p.SessionID, chain[:i+1])
			if invoked[span] {
				continue
			}
			invoked[span] = true
			parent := ""
			if i > 0 {
				parent = hopSpan(p.SessionID, chain[:i])
			}
			agent := name(chain[i])
			emit(trace.Event{TS: p.EventTime.Time, Source: source, Session: p.SessionID,
				Span: span, ParentSpan: parent, Agent: agent, Kind: trace.KindAgentInvoke,
				Target: "agent:" + agent})
		}

		in := invocation(p)
		target := targetOf(in)
		if target == "" {
			continue
		}
		call := trace.Event{TS: p.EventTime.Time, Source: source, Session: p.SessionID, Span: in.TraceID,
			ParentSpan: hopSpan(p.SessionID, chain), Agent: name(chain[len(chain)-1]),
			Kind: trace.KindToolCall, Target: target}
		ids := a.directNHIs(in)
		if len(ids) == 0 {
			emit(call)
		}
		for _, id := range ids {
			e := call
			e.NHI = id
			emit(e)
		}
	}
	return nil
}

// decodePart accepts a bare TracePart or a stream event {"trace": TracePart}.
func decodePart(raw json.RawMessage) (tracePart, error) {
	var env struct {
		SessionID string          `json:"sessionId"`
		Trace     json.RawMessage `json:"trace"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return tracePart{}, err
	}
	if env.SessionID == "" && len(env.Trace) > 0 {
		raw = env.Trace
	}
	var p tracePart
	if err := json.Unmarshal(raw, &p); err != nil {
		return tracePart{}, fmt.Errorf("decode trace part: %w", err)
	}
	if p.SessionID == "" {
		return tracePart{}, errors.New("trace part has no sessionId")
	}
	return p, nil
}

func invocation(p tracePart) *invocationInput {
	if p.Trace.Orchestration == nil {
		return nil
	}
	return p.Trace.Orchestration.InvocationInput
}

func targetOf(in *invocationInput) string {
	switch {
	case in == nil:
		return ""
	case in.ActionGroup != nil:
		op := in.ActionGroup.Function
		if op == "" {
			op = strings.TrimPrefix(in.ActionGroup.APIPath, "/")
		}
		return "action:" + in.ActionGroup.ActionGroupName + "/" + op
	case in.KnowledgeBase != nil:
		return "kb:" + in.KnowledgeBase.KnowledgeBaseID
	}
	return "" // collaborator hops are covered by agent_invoke events
}

func (a Adapter) directNHIs(in *invocationInput) []string {
	if in.ActionGroup == nil {
		return nil
	}
	found := map[string]bool{}
	for _, prm := range in.ActionGroup.Parameters {
		for _, f := range a.Detectors.Detect(prm.Name, prm.Value) {
			found[f.Fingerprint().ID] = true
		}
	}
	if len(in.ActionGroup.RequestBody) > 0 {
		var body any
		if json.Unmarshal(in.ActionGroup.RequestBody, &body) == nil {
			a.Detectors.WalkJSON("", body, func(_ string, f detect.Finding) { found[f.Fingerprint().ID] = true })
		}
	}
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// aliasChain returns the caller chain of alias ARNs, root first. A record
// without one belongs to a single-agent invocation.
func aliasChain(p tracePart) []string {
	out := make([]string, 0, len(p.CallerChain))
	for _, c := range p.CallerChain {
		out = append(out, c.AgentAliasArn)
	}
	if len(out) == 0 {
		out = append(out, "arn:aws:bedrock:::agent-alias/"+p.AgentID+"/"+p.AgentAliasID)
	}
	return out
}

func hopSpan(session string, chain []string) string {
	ids := make([]string, len(chain))
	for i, arn := range chain {
		ids[i] = arn[strings.LastIndexByte(arn, ':')+1:]
	}
	return "bedrock:" + session + ":" + strings.Join(ids, ">")
}

// agentIDFromArn turns ".../agent-alias/AGENTID/ALIASID" into "agent/AGENTID".
func agentIDFromArn(arn string) string {
	parts := strings.Split(arn, "/")
	if len(parts) >= 3 {
		return "agent/" + parts[len(parts)-2]
	}
	return arn
}
