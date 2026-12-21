package vscode

import "testing"

func TestParseServersWithComments(t *testing.T) {
	data := []byte(`{
	  // VS Code allows comments
	  "inputs": [],
	  "servers": {"gh": {"type": "http", "url": "https://api.githubcopilot.com/mcp/", "headers": {"Authorization": "Bearer x"}},}
	}`)
	got, err := Platform{}.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Headers["Authorization"] != "Bearer x" {
		t.Fatalf("got %+v", got)
	}
}
