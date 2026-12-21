package bedrock

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

const (
	supArn   = "arn:aws:bedrock:us-east-1:111122223333:agent-alias/SUPAGENT/SUPALIAS"
	coderArn = "arn:aws:bedrock:us-east-1:111122223333:agent-alias/CODERAG/CODERAL"
)

func TestParseMultiAgentTrace(t *testing.T) {
	pat := "ghp_" + strings.Repeat("k3", 18)
	in := `{"agentId":"SUPAGENT","agentAliasId":"SUPALIAS","sessionId":"s-91","eventTime":"2026-03-01T12:00:00Z","callerChain":[{"agentAliasArn":"` + supArn + `"}],"trace":{"orchestrationTrace":{"invocationInput":{"traceId":"t-1","invocationType":"AGENT_COLLABORATOR","agentCollaboratorInvocationInput":{"agentCollaboratorName":"coder","agentCollaboratorAliasArn":"` + coderArn + `"}}}}}
{"agentId":"CODERAG","agentAliasId":"CODERAL","sessionId":"s-91","eventTime":"2026-03-01T12:00:05Z","collaboratorName":"coder","callerChain":[{"agentAliasArn":"` + supArn + `"},{"agentAliasArn":"` + coderArn + `"}],"trace":{"orchestrationTrace":{"invocationInput":{"traceId":"t-2","invocationType":"ACTION_GROUP","actionGroupInvocationInput":{"actionGroupName":"github","function":"create_issue","executionType":"LAMBDA","parameters":[{"name":"title","type":"string","value":"bug"},{"name":"token","type":"string","value":"` + pat + `"}]}}}}}
{"agentId":"CODERAG","agentAliasId":"CODERAL","sessionId":"s-91","eventTime":"2026-03-01T12:00:09Z","collaboratorName":"coder","callerChain":[{"agentAliasArn":"` + supArn + `"},{"agentAliasArn":"` + coderArn + `"}],"trace":{"orchestrationTrace":{"rationale":{"text":"thinking"}}}}
{"agentId":"X","sessionId":"s-92","trace":{}}
`
	evs, err := trace.Load(context.Background(), Adapter{Detectors: detect.Default()}, strings.NewReader(in), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	g := trace.Build(evs, trace.Options{})
	if len(g.Edges) != 1 {
		t.Fatalf("edges: %+v\nevents: %+v", g.Edges, evs)
	}
	e := g.Edges[0]
	if e.NHI != nhi.ID(pat) || e.Agent != "coder" || e.Path != "agent/SUPAGENT > coder > action:github" || e.Uses[0] != trace.UseDirect {
		t.Fatalf("edge: %+v", e)
	}
	var invokes int
	for _, ev := range evs {
		if ev.Kind == trace.KindAgentInvoke {
			invokes++
		}
	}
	if invokes != 2 {
		t.Fatalf("want one agent_invoke per hop (2), got %d", invokes)
	}
}

func TestParseSDKStreamEventsWithPythonTimes(t *testing.T) {
	in := `{"trace": {"agentId":"CODERAG","agentAliasId":"CODERAL","sessionId":"s-93","eventTime":"2026-03-01 12:00:05.123456+00:00","callerChain":[{"agentAliasArn":"` + coderArn + `"}],"trace":{"orchestrationTrace":{"invocationInput":{"traceId":"t-9","invocationType":"KNOWLEDGE_BASE","knowledgeBaseLookupInput":{"knowledgeBaseId":"KB1","text":"q"}}}}}}
{"chunk": {"bytes": "aGVsbG8="}}
`
	evs, err := trace.Load(context.Background(), Adapter{Detectors: detect.Default()}, strings.NewReader(in), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[1].Target != "kb:KB1" || evs[1].TS.Nanosecond() != 123456000 || evs[1].Agent != "agent/CODERAG" {
		t.Fatalf("events: %+v", evs)
	}
}
