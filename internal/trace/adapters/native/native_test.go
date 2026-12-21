package native

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

func TestParseNormalisedEvents(t *testing.T) {
	in := `{"ts":"2026-03-01T12:00:00Z","source":"bedrock-trace","session":"s-91","span":"p-7","parent_span":"p-3","agent":"coder","kind":"tool_call","target":"mcp:github/create_issue","nhi":"a1b2c3"}
{"source":"iam","kind":"holds","target":"action:deploy","nhi":"role1"}
{"source":"x","kind":"tool_call"}
`
	evs, err := trace.Load(context.Background(), Adapter{}, strings.NewReader(in), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0].ParentSpan != "p-3" || evs[0].NHI != "a1b2c3" || evs[1].Kind != trace.KindHolds {
		t.Fatalf("got %+v", evs)
	}
}
