// Package proxy is a transparent MCP proxy. It relays JSON-RPC byte-for-byte
// over stdio or Streamable HTTP and emits one Event per tools/call describing
// which client called which server tool with which credentials.
package proxy

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Source is the event source name used by the trace adapter.
const Source = "mcp-proxy"

// Credential is a fingerprinted credential observed on or behind a call.
type Credential struct {
	NHI      string `json:"nhi"`
	Detector string `json:"detector"`
	// Where is env:NAME or launch-arg[i] (held by the server process), or
	// header:NAME or arg:<path> (present on the call itself).
	Where string `json:"where"`
}

// Event is one observed tools/call.
type Event struct {
	TS          time.Time    `json:"ts"`
	Source      string       `json:"source"`
	Transport   string       `json:"transport"`
	Session     string       `json:"session"`
	Span        string       `json:"span"`
	ParentSpan  string       `json:"parent_span,omitempty"`
	TraceID     string       `json:"trace_id,omitempty"` // W3C trace-id from traceparent
	Client      string       `json:"client"`
	Server      string       `json:"server"`
	Tool        string       `json:"tool"`
	RequestID   string       `json:"request_id,omitempty"`
	Credentials []Credential `json:"credentials"`
}

// Sink receives events. Implementations must be safe for concurrent use.
type Sink interface {
	Emit(Event)
}

// JSONLSink writes events as JSON lines.
type JSONLSink struct {
	mu      sync.Mutex
	enc     *json.Encoder
	OnError func(error)
}

func NewJSONLSink(w io.Writer) *JSONLSink { return &JSONLSink{enc: json.NewEncoder(w)} }

func (s *JSONLSink) Emit(e Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enc.Encode(e); err != nil && s.OnError != nil {
		s.OnError(err)
	}
}

// AsyncSink decouples request handling from event I/O. Emit hands the event
// to a bounded channel; one writer goroutine encodes and buffers events and
// flushes whenever the channel drains, so events reach the file promptly at
// low load and in large writes at high load. A full channel blocks Emit
// (backpressure: the proxy slows down rather than dropping events or growing
// memory without bound).
type AsyncSink struct {
	ch   chan Event
	done chan struct{}
	err  func(error)

	// mu makes Emit after Close a no-op instead of a send on a closed
	// channel: the stdio relay goroutine is not joined (it may sit in a read
	// on stdin) and can still be inside Inspect when the proxy shuts down.
	mu     sync.RWMutex
	closed bool
}

// flusher is the part of bufio.Writer AsyncSink needs.
type flusher interface {
	io.Writer
	Flush() error
}

// NewAsyncSink starts the writer goroutine. Close must be called to flush and
// stop it.
func NewAsyncSink(w flusher, queue int, onError func(error)) *AsyncSink {
	if onError == nil {
		onError = func(error) {}
	}
	s := &AsyncSink{ch: make(chan Event, queue), done: make(chan struct{}), err: onError}
	go s.run(w)
	return s
}

func (s *AsyncSink) run(w flusher) {
	defer close(s.done)
	enc := json.NewEncoder(w)
	for e := range s.ch {
		if err := enc.Encode(e); err != nil {
			s.err(err)
		}
		if len(s.ch) == 0 {
			if err := w.Flush(); err != nil {
				s.err(err)
			}
		}
	}
	if err := w.Flush(); err != nil {
		s.err(err)
	}
}

// Emit queues an event, blocking while the queue is full. After Close it
// drops the event.
func (s *AsyncSink) Emit(e Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.closed {
		s.ch <- e // the writer keeps draining until Close, so this cannot block forever
	}
}

// Close flushes queued events and waits for the writer.
func (s *AsyncSink) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
	<-s.done
}
