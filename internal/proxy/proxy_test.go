package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

var ghp = "ghp_" + strings.Repeat("Z9", 18)

type memSink struct {
	mu     sync.Mutex
	events []Event
}

func (m *memSink) Emit(e Event) { m.mu.Lock(); m.events = append(m.events, e); m.mu.Unlock() }
func (m *memSink) all() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}

func newInspector() (*Inspector, *memSink) {
	s := &memSink{}
	return &Inspector{Detectors: detect.Default(), Sink: s,
		Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }}, s
}

const (
	initMsg = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"clientInfo":{"name":"coder"}}}`
	listMsg = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
)

func callMsg(id int, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"create_issue","arguments":%s,"_meta":{"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}}}`, id, args)
}

// TestHelperProcess acts as a stdio MCP server: it echoes each line back.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("SG_HELPER") != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		fmt.Fprintf(os.Stdout, "echo:%s\n", sc.Text())
	}
	os.Exit(3)
}

func TestStdioRelaysUnchangedAndEmitsToolCalls(t *testing.T) {
	insp, sink := newInspector()
	in := strings.Join([]string{initMsg, listMsg, callMsg(2, `{"title":"x","token":"`+ghp+`"}`), "not json"}, "\n") + "\n"
	var out, errOut bytes.Buffer
	code, err := RunStdio(context.Background(), StdioConfig{
		Server:  "github",
		Command: []string{os.Args[0], "-test.run=TestHelperProcess"},
		Env:     append(os.Environ(), "SG_HELPER=1", "GITHUB_PERSONAL_ACCESS_TOKEN=held-secret-value-1"),
	}, insp, strings.NewReader(in), &out, &errOut)
	if err != nil {
		t.Fatalf("RunStdio: %v (stderr %s)", err, errOut.String())
	}
	if code != 3 {
		t.Fatalf("exit code %d, want child's 3", code)
	}

	var want strings.Builder
	for _, l := range strings.Split(strings.TrimSuffix(in, "\n"), "\n") {
		want.WriteString("echo:" + l + "\n")
	}
	if out.String() != want.String() {
		t.Fatalf("relay altered bytes:\n got %q\nwant %q", out.String(), want.String())
	}

	evs := sink.all()
	if len(evs) != 1 {
		t.Fatalf("want 1 tools/call event, got %d: %+v", len(evs), evs)
	}
	e := evs[0]
	if e.Client != "coder" || e.Server != "github" || e.Tool != "create_issue" || e.Transport != "stdio" ||
		e.RequestID != "2" || e.ParentSpan != "b7ad6b7169203331" || e.Span == "" {
		t.Fatalf("event: %+v", e)
	}
	where := map[string]string{}
	for _, c := range e.Credentials {
		where[c.Where] = c.NHI
	}
	if where["env:GITHUB_PERSONAL_ACCESS_TOKEN"] != nhi.ID("held-secret-value-1") || where["arg:token"] != nhi.ID(ghp) {
		t.Fatalf("credentials: %+v", e.Credentials)
	}
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), ghp) || strings.Contains(string(raw), "held-secret-value-1") {
		t.Fatal("event leaks a raw secret")
	}
}

func TestStdioRequiresCommand(t *testing.T) {
	insp, _ := newInspector()
	if _, err := RunStdio(context.Background(), StdioConfig{}, insp, strings.NewReader(""), io.Discard, io.Discard); err == nil {
		t.Fatal("want error without command")
	}
}

func TestHTTPProxyStreamableHTTP(t *testing.T) {
	var gotBodies []string
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBodies = append(gotBodies, string(body))
		mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			t.Error("authorization header not forwarded")
		}
		if strings.Contains(string(body), `"initialize"`) {
			w.Header().Set("Mcp-Session-Id", "sess-123")
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":0,"result":{}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{}}\n\n")
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	insp, sink := newInspector()
	p := NewHTTPProxy(u, "github", "", insp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	front := httptest.NewServer(p)
	defer front.Close()

	post := func(body, session string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, front.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+ghp)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := post(initMsg, "")
	resp.Body.Close()
	if resp.Header.Get("Mcp-Session-Id") != "sess-123" {
		t.Fatal("session header not relayed")
	}
	call := `[` + callMsg(5, `{"q":"x"}`) + `,` + listMsg + `]`
	resp = post(call, "sess-123")
	sse, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(sse), `"id":5`) {
		t.Fatalf("SSE response not relayed: %q", sse)
	}
	mu.Lock()
	if gotBodies[1] != call {
		t.Fatalf("upstream got altered body %q", gotBodies[1])
	}
	mu.Unlock()

	evs := sink.all()
	if len(evs) != 1 {
		t.Fatalf("want 1 event, got %+v", evs)
	}
	e := evs[0]
	if e.Client != "coder" || e.Session != sessionLabel("sess-123") || e.Transport != "http" ||
		len(e.Credentials) != 1 || e.Credentials[0].Where != "header:Authorization" || e.Credentials[0].NHI != nhi.ID(ghp) {
		t.Fatalf("event: %+v", e)
	}
	if strings.Contains(e.Session, "sess-123") {
		t.Fatal("raw session id leaked into events")
	}
}

func TestHTTPProxyRejectsOversizedBody(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	insp, _ := newInspector()
	p := NewHTTPProxy(u, "s", "", insp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.maxBody = 10
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", 11))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestParentSpan(t *testing.T) {
	const tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	hdr := http.Header{"Traceparent": {"00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"}}
	tests := []struct {
		name    string
		meta    map[string]any
		headers http.Header
		want    string
	}{
		{"explicit meta wins", map[string]any{"nhi-probe/parent_span": "p-3", "traceparent": tp}, hdr, "p-3"},
		{"meta traceparent", map[string]any{"traceparent": tp}, hdr, "b7ad6b7169203331"},
		{"http header", nil, hdr, "00f067aa0ba902b7"},
		{"malformed", map[string]any{"traceparent": "garbage"}, http.Header{"Traceparent": {"00-short-x-01"}}, ""},
		{"none", nil, nil, ""},
	}
	for _, tt := range tests {
		if got := parentSpan(tt.meta, tt.headers); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func FuzzInspect(f *testing.F) {
	for _, s := range []string{initMsg, listMsg, callMsg(1, `{"token":"`+ghp+`"}`), `[` + callMsg(2, `{}`) + `,` + initMsg + `]`, `{"method":"tools/call","params":"x"}`, `[1,2`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		insp, sink := newInspector()
		shard := newShard("s", "stdio", "srv", "", nil)
		insp.Inspect(shard, []byte(body), http.Header{"Authorization": {"Bearer " + ghp}})
		for _, e := range sink.all() {
			raw, _ := json.Marshal(e)
			if strings.Contains(string(raw), ghp) {
				t.Fatalf("event leaks secret: %s", raw)
			}
		}
	})
}

func TestStdioCancelStopsServerGracefully(t *testing.T) {
	insp, _ := newInspector()
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe() // client that never closes stdin
	defer pw.Close()
	errOut := &lockedBuf{}
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		// The server ignores SIGINT and exits 0 on SIGTERM, proving it is
		// signalled (not killed) and that its real status is reported.
		code, err := RunStdio(ctx, StdioConfig{Server: "s", Command: []string{"sh", "-c", `trap '' INT; trap 'echo term >&2; exit 0' TERM; while :; do sleep 0.05; done`}},
			insp, pr, io.Discard, errOut)
		done <- result{code, err}
	}()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case res := <-done:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", res.err)
		}
		if res.code != 0 {
			t.Fatalf("server exited 0 on SIGTERM, RunStdio reported %d", res.code)
		}
	case <-time.After(StopGrace + time.Second):
		t.Fatal("RunStdio did not return after cancel")
	}
	if el := time.Since(start); el > StopGrace {
		t.Errorf("graceful stop took %v", el)
	}
	if got := errOut.String(); !strings.Contains(got, "term") {
		t.Errorf("server was not sent SIGTERM; stderr %q", got)
	}
}

// lockedBuf is a bytes.Buffer safe for exec's copy goroutine and the test.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
