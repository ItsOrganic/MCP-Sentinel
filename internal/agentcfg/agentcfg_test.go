package agentcfg

import (
	"encoding/json"
	"testing"
)

func TestStripJSONC(t *testing.T) {
	in := `{
	  // comment with "quote"
	  "url": "http://x//not-a-comment", /* block */
	  "list": [1, 2,],
	}`
	var v map[string]any
	if err := json.Unmarshal(StripJSONC([]byte(in)), &v); err != nil {
		t.Fatalf("not valid JSON after strip: %v\n%s", err, StripJSONC([]byte(in)))
	}
	if v["url"] != "http://x//not-a-comment" {
		t.Fatalf("string content altered: %v", v["url"])
	}
}

func TestParseMCPServersKey(t *testing.T) {
	data := []byte(`{"servers": {"b": {"url": "https://b"}, "a": {"command": "npx", "args": ["x"], "env": {"K": "v"}}}}`)
	got, err := ParseMCPServersKey(data, "servers", "workspace")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "a" || got[0].Env["K"] != "v" || got[1].URL != "https://b" || got[1].Scope != "workspace" {
		t.Fatalf("got %+v", got)
	}
	if _, err := ParseMCPServersKey([]byte(`{"servers": {"a": {"args": "notalist"}}}`), "servers", ""); err == nil {
		t.Fatal("malformed server should fail")
	}
}

func FuzzStripJSONC(f *testing.F) {
	for _, s := range []string{`{"a": 1, /* c */ "b": [1,2,],} // x`, `"//not"`, `{"s":"a\"//b"}`, `/*`, `[,]`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := StripJSONC([]byte(in))
		// Valid JSON without comments or trailing commas must pass unchanged
		// in meaning.
		var a, b any
		if json.Unmarshal([]byte(in), &a) == nil {
			if err := json.Unmarshal(out, &b); err != nil {
				t.Fatalf("valid JSON %q broken by StripJSONC: %q (%v)", in, out, err)
			}
			if ja, jb := mustJSON(a), mustJSON(b); ja != jb {
				t.Fatalf("meaning changed: %s -> %s", ja, jb)
			}
		}
	})
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
