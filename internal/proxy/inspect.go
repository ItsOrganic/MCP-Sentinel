package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
)

// kestrelShard holds per-session proxy state: who the client is, which server
// it talks to, and the credentials the server process was launched with.
type kestrelShard struct {
	id        string
	transport string
	server    string

	mu     sync.Mutex
	client string

	// held are credentials present for the whole session (server env/argv).
	held []Credential
}

func newShard(id, transport, server, client string, held []Credential) *kestrelShard {
	return &kestrelShard{id: id, transport: transport, server: server, client: client, held: held}
}

func (s *kestrelShard) setClientIfUnknown(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == "" && name != "" {
		s.client = name
	}
}

func (s *kestrelShard) clientName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == "" {
		return "unknown"
	}
	return s.client
}

// Inspector turns client->server JSON-RPC traffic into events. It never
// modifies the traffic.
type Inspector struct {
	Detectors detect.Set
	Sink      Sink
	Now       func() time.Time
}

type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments any            `json:"arguments"`
	Meta      map[string]any `json:"_meta"`
}

type initializeParams struct {
	ClientInfo struct {
		Name string `json:"name"`
	} `json:"clientInfo"`
}

// decodeMessages accepts a single JSON-RPC message or a batch. Payloads that
// are not JSON-RPC are ignored: the proxy is an observer, not a validator.
func decodeMessages(body []byte) []rpcMessage {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil
	}
	if body[0] == '[' {
		var batch []rpcMessage
		if json.Unmarshal(body, &batch) != nil {
			return nil
		}
		return batch
	}
	var m rpcMessage
	if json.Unmarshal(body, &m) != nil {
		return nil
	}
	return []rpcMessage{m}
}

// Inspect observes one client->server payload for a session. headers may be
// nil (stdio).
func (in *Inspector) Inspect(shard *kestrelShard, body []byte, headers http.Header) {
	for _, m := range decodeMessages(body) {
		switch m.Method {
		case "initialize":
			var p initializeParams
			if json.Unmarshal(m.Params, &p) == nil {
				shard.setClientIfUnknown(p.ClientInfo.Name)
			}
		case "tools/call":
			var p toolCallParams
			if json.Unmarshal(m.Params, &p) != nil {
				continue
			}
			in.Sink.Emit(in.toolCallEvent(shard, m, p, headers))
		}
	}
}

func (in *Inspector) toolCallEvent(shard *kestrelShard, m rpcMessage, p toolCallParams, headers http.Header) Event {
	now := time.Now
	if in.Now != nil {
		now = in.Now
	}
	creds := append([]Credential(nil), shard.held...)
	creds = append(creds, headerCredentials(in.Detectors, headers)...)
	in.Detectors.WalkJSON("", p.Arguments, func(path string, f detect.Finding) {
		creds = append(creds, Credential{NHI: f.Fingerprint().ID, Detector: f.Detector, Where: "arg:" + path})
	})
	if creds == nil {
		creds = []Credential{}
	}
	return Event{
		TS:          now().UTC(),
		Source:      Source,
		Transport:   shard.transport,
		Session:     shard.id,
		Span:        newSpanID(),
		ParentSpan:  parentSpan(p.Meta, headers),
		TraceID:     traceID(p.Meta, headers),
		Client:      shard.clientName(),
		Server:      shard.server,
		Tool:        p.Name,
		RequestID:   strings.Trim(string(m.ID), `"`),
		Credentials: creds,
	}
}

func headerCredentials(set detect.Set, h http.Header) []Credential {
	if len(h) == 0 {
		return nil
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []Credential
	for _, k := range names {
		for _, v := range h[k] {
			for _, f := range set.Detect(k, v) {
				out = append(out, Credential{NHI: f.Fingerprint().ID, Detector: f.Detector, Where: "header:" + k})
			}
		}
	}
	return out
}

// EnvCredentials fingerprints credentials in a KEY=VALUE environment and a
// launch argv; these are held by the server process for the whole session.
func EnvCredentials(set detect.Set, environ, argv []string) []Credential {
	env := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	var out []Credential
	set.DetectMap(env, func(k string, f detect.Finding) {
		out = append(out, Credential{NHI: f.Fingerprint().ID, Detector: f.Detector, Where: "env:" + k})
	})
	set.DetectArgv(argv, func(loc string, f detect.Finding) {
		out = append(out, Credential{NHI: f.Fingerprint().ID, Detector: f.Detector, Where: "launch-" + loc})
	})
	return out
}

// parentSpan extracts the caller's span so proxy events join the agent's own
// trace. Sources, in order: an explicit "nhi-probe/parent_span" in _meta, a
// W3C traceparent in _meta (reserved by the MCP spec), and the HTTP
// traceparent header (sent by Claude Code on outbound HTTP MCP requests when
// its tracing is enabled).
func parentSpan(meta map[string]any, headers http.Header) string {
	if s, ok := meta["nhi-probe/parent_span"].(string); ok && s != "" {
		return s
	}
	if tp, ok := meta["traceparent"].(string); ok {
		if id := traceparentSpan(tp); id != "" {
			return id
		}
	}
	return traceparentSpan(headers.Get("traceparent"))
}

// traceID returns the W3C trace-id the caller propagated, if any. Trace
// consumers key the call's session on it, so it joins the caller's span tree.
func traceID(meta map[string]any, headers http.Header) string {
	tp, _ := meta["traceparent"].(string)
	if tp == "" {
		tp = headers.Get("traceparent")
	}
	if parts := strings.Split(tp, "-"); len(parts) == 4 && len(parts[1]) == 32 && len(parts[2]) == 16 {
		return parts[1]
	}
	return ""
}

// traceparentSpan returns the parent-id of "00-<32 hex>-<16 hex>-<2 hex>".
func traceparentSpan(tp string) string {
	if parts := strings.Split(tp, "-"); len(parts) == 4 && len(parts[1]) == 32 && len(parts[2]) == 16 {
		return parts[2]
	}
	return ""
}

func newSpanID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "span-unavailable"
	}
	return hex.EncodeToString(b[:])
}

func newSessionID(prefix string) string { return prefix + "-" + newSpanID() }
