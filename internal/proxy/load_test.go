package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
)

// TestHTTPProxyConcurrentSessions drives many sessions at once through the
// striped session table and the bounded async sink (queue of 1, so Emit is
// under constant backpressure): every call yields exactly one event with its
// own session's client, and DELETE removes every session.
func TestHTTPProxyConcurrentSessions(t *testing.T) {
	const sessions, calls = 200, 5
	var next atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"initialize"`)) {
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("sid-%d", next.Add(1)))
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer upstream.Close()

	var out bytes.Buffer
	sink := NewAsyncSink(bufio.NewWriter(&out), 1, func(err error) { t.Error(err) })
	u, _ := url.Parse(upstream.URL)
	p := NewHTTPProxy(u, "github", "", &Inspector{Detectors: detect.Default(), Sink: sink},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	front := httptest.NewServer(p)
	defer front.Close()

	post := func(body, sid string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, front.URL, strings.NewReader(body))
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return nil
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	var wg sync.WaitGroup
	for i := 0; i < sessions; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := post(fmt.Sprintf(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"clientInfo":{"name":"agent-%d"}}}`, i), "")
			if resp == nil {
				return
			}
			sid := resp.Header.Get("Mcp-Session-Id")
			for c := 0; c < calls; c++ {
				post(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"t","arguments":{}}}`, c+1), sid)
			}
			req, _ := http.NewRequest(http.MethodDelete, front.URL, nil)
			req.Header.Set("Mcp-Session-Id", sid)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	sink.Close()

	perSession := map[string]map[string]int{}
	dec := json.NewDecoder(&out)
	n := 0
	for dec.More() {
		var e Event
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		n++
		if perSession[e.Session] == nil {
			perSession[e.Session] = map[string]int{}
		}
		perSession[e.Session][e.Client]++
	}
	if n != sessions*calls || len(perSession) != sessions {
		t.Fatalf("events=%d sessions=%d", n, len(perSession))
	}
	for s, clients := range perSession {
		if len(clients) != 1 || clients["unknown"] > 0 {
			t.Fatalf("session %s mixed clients: %v", s, clients)
		}
	}
	if left := p.sessions.len(); left != 0 {
		t.Fatalf("%d sessions left after DELETE", left)
	}
	front.CloseClientConnections()
	http.DefaultClient.CloseIdleConnections()
}

func TestAsyncSinkEmitAfterClose(t *testing.T) {
	var out bytes.Buffer
	s := NewAsyncSink(bufio.NewWriter(&out), 2, nil)
	for i := 0; i < 100; i++ {
		s.Emit(Event{Tool: fmt.Sprint(i)})
	}
	s.Close()
	s.Emit(Event{Tool: "late"}) // must not panic
	s.Close()
	if n := strings.Count(out.String(), "\n"); n != 100 {
		t.Fatalf("flushed %d events, want 100", n)
	}
}
