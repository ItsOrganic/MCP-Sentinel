package proxy

import (
	"bytes"
	"context"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

const sessionHeader = "Mcp-Session-Id"

// DefaultMaxBody bounds how much of a request body is buffered for inspection.
const DefaultMaxBody = 8 << 20

// HTTPProxy relays MCP Streamable HTTP to an upstream server unchanged,
// including SSE response streams.
type HTTPProxy struct {
	server  string
	client  string
	insp    *Inspector
	log     *slog.Logger
	maxBody int64
	rp      *httputil.ReverseProxy

	sessions sessionTable // Mcp-Session-Id -> shard
}

// sessionStripes is the number of independently locked buckets in the
// session table. Requests for different sessions almost never share a lock.
const sessionStripes = 64

// sessionTable maps session IDs to their shards. It is striped by hash so
// there is no global lock on the request path.
type sessionTable struct {
	stripes [sessionStripes]struct {
		mu sync.Mutex
		m  map[string]*kestrelShard
	}
}

func (t *sessionTable) stripe(sid string) (*sync.Mutex, map[string]*kestrelShard) {
	h := fnv.New32a()
	h.Write([]byte(sid))
	s := &t.stripes[h.Sum32()%sessionStripes]
	s.mu.Lock()
	if s.m == nil {
		s.m = map[string]*kestrelShard{}
	}
	return &s.mu, s.m
}

// getOrCreate returns the shard for sid, creating it with mk if absent.
func (t *sessionTable) getOrCreate(sid string, mk func() *kestrelShard) *kestrelShard {
	mu, m := t.stripe(sid)
	defer mu.Unlock()
	if s, ok := m[sid]; ok {
		return s
	}
	s := mk()
	m[sid] = s
	return s
}

// bind registers s under sid unless sid is already known.
func (t *sessionTable) bind(sid string, s *kestrelShard) bool {
	mu, m := t.stripe(sid)
	defer mu.Unlock()
	if _, ok := m[sid]; ok {
		return false
	}
	m[sid] = s
	return true
}

func (t *sessionTable) remove(sid string) {
	mu, m := t.stripe(sid)
	defer mu.Unlock()
	delete(m, sid)
}

func (t *sessionTable) len() int {
	n := 0
	for i := range t.stripes {
		s := &t.stripes[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

type shardKey struct{}

// NewHTTPProxy builds a proxy to upstream for the named server. client may be
// empty, in which case it is learned from each session's initialize.
func NewHTTPProxy(upstream *url.URL, server, client string, insp *Inspector, log *slog.Logger) *HTTPProxy {
	p := &HTTPProxy{
		server: server, client: client, insp: insp, log: log,
		maxBody: DefaultMaxBody,
	}
	rp := httputil.NewSingleHostReverseProxy(upstream)
	director := rp.Director
	rp.Director = func(r *http.Request) {
		director(r)
		r.Host = upstream.Host
	}
	rp.FlushInterval = -1 // stream SSE immediately
	rp.ModifyResponse = p.bindSession
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Error("upstream request failed", "server", server, "err", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}
	p.rp = rp
	return p
}

func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get(sessionHeader)
	shard := p.shardFor(sid)

	if r.Method == http.MethodPost && r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, p.maxBody+1))
		r.Body.Close()
		if err != nil {
			http.Error(w, "read request body", http.StatusBadRequest)
			return
		}
		if int64(len(body)) > p.maxBody {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		p.insp.Inspect(shard, body, r.Header)
	}

	r = r.WithContext(context.WithValue(r.Context(), shardKey{}, shard))
	p.rp.ServeHTTP(w, r)

	if r.Method == http.MethodDelete && sid != "" {
		p.sessions.remove(sid)
	}
}

// shardFor returns the session's shard, or a fresh unregistered one for
// requests without a session (initialize, or stateless servers).
func (p *HTTPProxy) shardFor(sid string) *kestrelShard {
	if sid != "" {
		return p.sessions.getOrCreate(sid, func() *kestrelShard {
			return newShard(sessionLabel(sid), "http", p.server, p.client, nil)
		})
	}
	return newShard(newSessionID("http"), "http", p.server, p.client, nil)
}

// bindSession registers the shard created for an initialize request under the
// session ID the server assigns, so the learned client name sticks.
func (p *HTTPProxy) bindSession(resp *http.Response) error {
	sid := resp.Header.Get(sessionHeader)
	shard, _ := resp.Request.Context().Value(shardKey{}).(*kestrelShard)
	if sid == "" || shard == nil || resp.Request.Header.Get(sessionHeader) != "" {
		return nil
	}
	// The shard is not shared yet: only this request holds it.
	shard.id = sessionLabel(sid)
	p.sessions.bind(sid, shard)
	return nil
}

// sessionLabel avoids echoing server-issued session IDs into event logs.
func sessionLabel(sid string) string { return "http-" + nhi.ID(sid) }
