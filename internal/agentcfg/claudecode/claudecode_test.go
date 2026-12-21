package claudecode

import "testing"

func TestParseUserAndProjectServers(t *testing.T) {
	data := []byte(`{
	  "mcpServers": {"github": {"command": "npx", "env": {"GITHUB_TOKEN": "t"}}},
	  "projects": {"/repo": {"mcpServers": {"linear": {"url": "https://mcp.linear.app/sse"}}}}
	}`)
	got, err := Platform{}.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "github" || got[0].Scope != "user" ||
		got[1].Name != "linear" || got[1].Scope != "project:/repo" {
		t.Fatalf("got %+v", got)
	}
}
