package mcpproxy

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

func TestParse(t *testing.T) {
	in := `{"ts":"2026-03-01T12:00:00Z","source":"mcp-proxy","transport":"stdio","session":"stdio-1","span":"a1","parent_span":"p-3","client":"coder","server":"github","tool":"create_issue","credentials":[{"nhi":"envkey","detector":"github-pat","where":"env:GITHUB_TOKEN"},{"nhi":"hdr","detector":"bearer-token","where":"header:Authorization"},{"nhi":"arg","detector":"keyed-secret","where":"arg:token"}]}
{"ts":"2026-03-01T12:01:00Z","source":"mcp-proxy","transport":"stdio","session":"stdio-1","span":"a2","client":"coder","server":"github","tool":"list","credentials":[{"nhi":"envkey","detector":"github-pat","where":"env:GITHUB_TOKEN"}]}
garbage line
`
	evs, err := trace.Load(context.Background(), Adapter{}, strings.NewReader(in), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range evs {
		kinds = append(kinds, e.Kind+":"+e.Target+":"+e.NHI)
	}
	want := "holds:mcp:github:envkey tool_call:mcp:github/create_issue:hdr tool_call:mcp:github/create_issue:arg tool_call:mcp:github/list:"
	if strings.Join(kinds, " ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(kinds, " "), want)
	}
	if evs[1].Agent != "coder" || evs[1].ParentSpan != "p-3" || evs[1].Session != "stdio-1" {
		t.Fatalf("call event: %+v", evs[1])
	}
}
