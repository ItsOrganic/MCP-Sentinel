# Contributing to nhi-probe

This guide covers the two things you need to do confidently in this codebase:

1. [Add an adapter for another agent platform](#1-adding-an-adapter-for-another-agent-platform)
   (a trace source, a scan config parser, or both).
2. [Explain what every goroutine does when you press Ctrl-C](#2-what-every-goroutine-does-on-ctrl-c).

```
export PATH=$HOME/sdk/go1.25.13/bin:$PATH   # Go 1.25
go build ./cmd/nhi-probe && go test -race ./...
```

## Layout in one screen

```
cmd/nhi-probe/            CLI: scan, proxy, trace, hook, redact (flag parsing + wiring only)
internal/nhi/             fingerprints, first-4/last-4 hints, redaction markers
internal/detect/          Detector interface, signatures, JSON walking and redaction
internal/agentcfg/        Platform interface + one package per agent config format
internal/platforms/       registry of agentcfg platforms (scan)
internal/scan/            Scanner: platforms x detectors -> Inventory (deduplicated by SHA-256)
internal/proxy/           MCP proxy: Inspector, kestrelShard (per-session state), stdio, HTTP
internal/trace/           Event, Adapter interface, graph, correlation, lineage, reports
internal/trace/adapters/  registry of trace adapters + one package per source
```

The two extension interfaces, and nothing else, are what a new platform touches:

```go
// internal/trace/adapter.go: a trace source
type Adapter interface {
    Name() string                                                     // -input NAME=path
    Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(Event)) error
}

// internal/agentcfg/agentcfg.go: a scan config format
type Platform interface {
    Name() string                    // -agent NAME=PLATFORM:path
    Locate(env Env) []string         // default config paths (nil for cloud agents)
    Parse(data []byte) ([]Server, error)
}
```

---

## 1. Adding an adapter for another agent platform

There are two kinds of "adapter". Ask which one is meant, or do both:

| you want `nhi-probe` to... | implement | package goes in | register in |
|---|---|---|---|
| **trace** a platform's runtime signal (hooks, spans, logs) | `trace.Adapter` | `internal/trace/adapters/<name>/` | `internal/trace/adapters/adapters.go` |
| **scan** a platform's config files for wired credentials | `agentcfg.Platform` | `internal/agentcfg/<name>/` | `internal/platforms/platforms.go` |

Either way it is **one new package plus one registry line**. Nothing else
changes: the CLI flags, graph, risks, lineage, fuzz test and capture harness
pick it up automatically. Both examples below were built, vetted and tested
in a copy of this repo (about 3 s of build and test).

### 1a. Trace adapter: the 8-step recipe

1. **Get a real record first.** Capture one line of the platform's actual
   output and redact it: `nhi-probe redact -in raw.jsonl -out sample.jsonl`.
   Never write the struct from memory.
2. **Decide the mapping** to the normalised `trace.Event`:

   | Event field | ask yourself |
   |---|---|
   | `ts` | which field is the time? (`trace.Time` accepts RFC 3339 and Python formats) |
   | `session` | what groups one conversation/run? |
   | `span` / `parent_span` | what links a call to the agent that made it? Without this there is no delegation chain |
   | `agent` | where is the agent's name? |
   | `kind` | `tool_call` for a tool, `agent_invoke` for an agent starting (target `agent:<name>`), `span` for structure only, `holds` for "resource R holds NHI N" |
   | `target` | use `trace.ToolTarget(tool, server)`; it turns `mcp__github__x` or `(x, "github")` into `mcp:github/x` |
   | `nhi` | run `Detectors.WalkJSON` over the call arguments; markers from redacted captures resolve automatically |

3. **Create the package** from this template:

```go
// Package myplatform normalises <platform> records: <where they come from>.
package myplatform

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

const source = "myplatform"

// Adapter normalises <platform> captures. Detectors find credentials on calls.
type Adapter struct {
	Detectors detect.Set
}

func (Adapter) Name() string { return source }

// record mirrors one line of the platform's real output. Copy field names
// from a real capture, not from memory.
type record struct {
	TS       time.Time      `json:"ts"`
	Session  string         `json:"session"`
	ID       string         `json:"id"`
	ParentID string         `json:"parent_id"`
	Agent    string         `json:"agent"`
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args"`
}

// Parse streams: emit each event as soon as its line is decoded, so a 10M-line
// input never sits in memory. EachJSONLine stops on ctx and keeps line order
// even with parallel decoding (trace -decode-workers).
func (a Adapter) Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(trace.Event)) error {
	return trace.EachJSONLine(ctx, r, log, source, func(rec record) {
		e := trace.Event{
			TS: rec.TS, Source: source, Session: rec.Session,
			Span: rec.ID, ParentSpan: rec.ParentID, Agent: rec.Agent,
			Kind: trace.KindToolCall, Target: trace.ToolTarget(rec.Tool, ""),
		}
		ids := map[string]bool{}
		a.Detectors.WalkJSON("", map[string]any(rec.Args), func(_ string, f detect.Finding) {
			ids[f.Fingerprint().ID] = true
		})
		if len(ids) == 0 {
			emit(e)
		}
		for _, id := range slices.Sorted(maps.Keys(ids)) { // sorted: deterministic output
			c := e
			c.NHI = id
			emit(c)
		}
	})
}
```

4. **Register it** (one line) in `internal/trace/adapters/adapters.go`:

```go
	for _, a := range []trace.Adapter{
		...
		myplatform.Adapter{Detectors: d},   // <- add
	} {
```

5. **Unit test** with a line cut from the real capture:

```go
package myplatform

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

func TestParse(t *testing.T) {
	in := `{"ts":"2026-03-01T12:00:00Z","session":"s1","id":"c1","parent_id":"a1","agent":"coder","tool":"mcp__github__create_issue","args":{"token":"opaque-secret-42"}}`
	evs, err := trace.Load(context.Background(), Adapter{Detectors: detect.Default()}, strings.NewReader(in), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Target != "mcp:github/create_issue" || evs[0].NHI == "" {
		t.Fatalf("events: %+v", evs)
	}
}
```

6. **Run it:** `go vet ./... && go test -race ./...`. `FuzzAdapters` now also
   fuzzes your adapter (`go test -run=^$ -fuzz=FuzzAdapters -fuzztime=20s ./internal/trace/adapters`).
7. **Pin the real capture:** put it in `captures/myplatform/`, then run
   `go test ./internal/trace/adapters -run TestCaptures`. It fails on any
   unredacted secret or skipped record. Review the events and pin them with `-update`.
8. **Use it:** `nhi-probe trace -input myplatform=captures/myplatform/run1.jsonl --lineage`.

Rules the template already follows, and you should be able to explain:

- **Never fail the whole file for one bad record.** `EachJSONLine` logs a
  warning with the line number and skips it. Return an error only if the
  input as a whole is unusable.
- **Deterministic output**: iterate maps in sorted order. Golden files and the
  "identical output for any worker count" requirement depend on it.
- **ctx is honoured** inside `EachJSONLine`; a custom loop must check `ctx.Err()` itself.
- **Never keep or print raw secrets**: only `f.Fingerprint().ID` leaves the adapter.
- **Validation is free.** `trace.Load` drops events that fail `Event.Validate`
  and logs why, so a mapping mistake shows up as a warning, not as a bad graph.

### 1b. Reference adapters to point at

| adapter | shows how to... |
|---|---|
| `openaiagents` | turn a span tree into agent and tool events; re-link SDK handoffs (the receiving agent's span starts at the trace root) so chains read `supervisor > coder > mcp:github` |
| `claudehooks` | build spans when the platform has none (`cc:<session>`, `cc:<session>:<subagent>`); dedupe Pre/PostToolUse |
| `bedrock` | two passes (learn agent names from collaborator invocations, then emit); accept SDK-wrapped records |
| `mcpproxy` | emit `holds` events for credentials a server holds at launch |
| `otel` | stream a non-line-delimited format with `json.Decoder` |

### 1c. Scan platform (config parser): Gemini CLI as the example

Gemini CLI keeps MCP servers under `mcpServers` in `~/.gemini/settings.json`
(user), `.gemini/settings.json` (project) and `/etc/gemini-cli/settings.json`
(system, Linux). The shape matches Claude/Cursor, so the shared helper
`agentcfg.ParseMCPServersKey` does the parsing:

```go
// Package geminicli parses Gemini CLI settings.json files, which keep MCP
// servers under "mcpServers" (user, project and system scope).
package geminicli

import (
	"path/filepath"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
)

type Platform struct{}

func (Platform) Name() string { return "gemini-cli" }

func (Platform) Locate(env agentcfg.Env) []string {
	paths := []string{
		filepath.Join(env.Home, ".gemini", "settings.json"),
		filepath.Join(env.Cwd, ".gemini", "settings.json"),
	}
	if env.GOOS == "linux" {
		paths = append(paths, "/etc/gemini-cli/settings.json")
	}
	return paths
}

func (Platform) Parse(data []byte) ([]agentcfg.Server, error) {
	return agentcfg.ParseMCPServersKey(data, "mcpServers", "")
}
```

Register it in `internal/platforms/platforms.go` (`geminicli.Platform{},`),
then test it:

```go
package geminicli

import "testing"

func TestParse(t *testing.T) {
	got, err := Platform{}.Parse([]byte(`{"theme": "dark", "mcpServers": {"github": {"command": "npx", "env": {"GITHUB_TOKEN": "$GITHUB_TOKEN"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "github" || got[0].Env["GITHUB_TOKEN"] != "$GITHUB_TOKEN" {
		t.Fatalf("got %+v", got)
	}
}
```

`nhi-probe scan` now discovers it, and `-agent name=gemini-cli:/path` works.
Placeholders such as `$GITHUB_TOKEN` are not reported (the keyed detector
skips `$`/`${`), while a literal token is.

If the format is not the common `{name: {command, args, env, url, headers}}`
shape, decode it yourself and fill `agentcfg.Server`:

- `Resource` names the trace target the server backs (default `mcp:<name>`).
  This is how scan holdings meet trace calls for **implicit use**, e.g.
  `action:<group>` for a Bedrock action group.
- `Identities` holds non-secret NHIs such as IAM role ARNs; see `internal/agentcfg/bedrock`.
- A config that holds no secrets on disk (only a keychain reference) still
  matters: return the server so its wiring appears, and say where the secret lives.

### 1d. Questions to expect, with short answers

- *Why an interface with two methods?* `Parse` is the only thing that differs
  between sources. Everything after normalisation (graph, risks, output) is
  shared, so a new platform cannot break it.
- *Why does the adapter, not the graph, detect secrets?* Only the adapter
  knows which fields are call arguments. The graph sees fingerprints only.
- *How do you know the mapping is right?* The real capture is pinned under
  `captures/`; `TestCaptures` fails on any skipped record or any drift from
  the reviewed golden file.
- *What if the platform has no parent span?* Synthesise a stable one (as
  `claudehooks` does), or leave it empty: proxy correlation
  (`-correlate-window`) can still attach calls by target and time.


---

## 2. What every goroutine does on Ctrl-C

The short answer: **one signal goroutine cancels a root `context.Context`;
everything else either polls that context or is stopped by a goroutine
watching it.** No goroutine is ever killed directly; the process exits when
`main` returns from `run`.

### The common part (every subcommand)

`cmd/nhi-probe/main.go:29`

```go
ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
go func() { <-ctx.Done(); stop() }()
code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
stop()
os.Exit(code)
```

| goroutine | started by | on Ctrl-C |
|-----------|------------|-----------|
| **main** | runtime | is running a subcommand; reacts as described per command below, then returns an exit code and calls `os.Exit` |
| **signal loop** | `os/signal` (`signal_unix.go:21`, started on first `Notify`) | receives SIGINT from the runtime and delivers it to the NotifyContext channel |
| **NotifyContext watcher** | `signal.NotifyContext` | receives the signal and calls `cancel()`: **this is the moment the root ctx is cancelled** |
| **re-arm** | `main.go:32` | wakes on `ctx.Done()` and calls `stop()`, restoring default signal handling, so a **second Ctrl-C kills the process immediately** instead of being swallowed |

Everything below happens because `ctx.Done()` is now closed.

### `proxy` over stdio (`internal/proxy/stdio.go`)

The proxy sits between the agent (its stdin/stdout) and the MCP server (a child process).

| goroutine | code | what it does normally | on Ctrl-C |
|-----------|------|-----------------------|-----------|
| **main** | `stdio.go:59` `cmd.Wait()` | blocks until the server exits | `Wait` returns once the server has exited (see watcher); `RunStdio` sees `ctx.Err() != nil` and returns `context.Canceled`; `runProxy` logs `mcp proxy stopped` and exits |
| **relay** (client to server) | `stdio.go:54` | reads one line from the agent, writes it **unchanged** to the server's stdin, then calls `Inspector.Inspect`, which emits an event for `tools/call` | stays blocked in a read on the agent's stdin; it is **not joined**, and it ends when the process exits. It never holds a partial event: each event is one `Encode` = one `write(2)` (`event.go:57`), so the events file only ever contains whole JSON lines |
| **exec watchCtx** | `os/exec` (`exec.go:775`), because `cmd.Cancel`/`WaitDelay` are set | waits for either the process to exit or ctx to be cancelled | calls our `cmd.Cancel` = **SIGTERM to the server** (`stdio.go:40`); if the server is still alive after `StopGrace` = 1 s (`WaitDelay`), kills it with SIGKILL and closes its pipes |
| server to client | none | the server writes straight to our stdout: `cmd.Stdout` is an `*os.File`, so `os/exec` passes the fd through (`exec.go:584`) and starts **no copy goroutine** | n/a |

Timeline: Ctrl-C → ctx cancelled → SIGTERM to the server → it exits (measured
25 ms) or is killed at 1 s (measured 1010 ms) → `Wait` returns → exit.
Covered by `TestStdioCancelStopsServerGracefully`.

When you press Ctrl-C in a terminal, the server also gets its own SIGINT from
the TTY (same process group). Under an agent such as Claude Code, the agent
closes our stdin instead: relay hits EOF, closes the server's stdin, the
server exits and `Wait` returns with no signal involved.

### `proxy` over Streamable HTTP (`cmd/nhi-probe/proxy.go`, `internal/proxy/http.go`)

| goroutine | code | what it does normally | on Ctrl-C |
|-----------|------|-----------------------|-----------|
| **main** | `srv.ListenAndServe()` | accept loop | returns `http.ErrServerClosed` as soon as `Shutdown` closes the listener, then **waits on `stopped`** so in-flight work can finish before exit |
| **shutdown** | `proxy.go:91` | blocked on `<-ctx.Done()` | calls `srv.Shutdown` with `shutdownGrace` = 1.5 s: closes the listener, closes idle connections, waits for active requests. If the grace expires (long-lived SSE streams), `srv.Close()` force-closes every connection. Then `close(stopped)` |
| **per-connection** (one per client connection) | `net/http` | runs `HTTPProxy.ServeHTTP`: buffers the POST body (max 8 MiB), `Inspect`s it, then `ReverseProxy` forwards it unchanged and streams the response (`FlushInterval = -1`, so SSE flushes immediately) | an in-flight `tools/call` completes normally within the grace period. A stream still open at 1.5 s has its connection closed, so its request context is cancelled and `ReverseProxy` aborts the upstream request |
| **transport readLoop / writeLoop** (two per upstream connection) | `net/http.Transport` | move bytes to and from the upstream MCP server | end when their request is cancelled or the connection closes; idle ones are released at process exit |

Session state (`kestrelShard`, keyed by `Mcp-Session-Id`) lives in a
64-stripe `sessionTable` (`http.go`): each stripe has its own mutex, so there
is no global lock on the request path. It needs no shutdown because it is in
memory only.

### The event writer (both proxy transports)

| goroutine | code | what it does normally | on Ctrl-C |
|-----------|------|-----------------------|-----------|
| **sink writer** | `event.go` `AsyncSink.run` | `Inspect` hands each event to a bounded channel (`-queue`, default 4096). This one goroutine encodes events into a 64 KiB buffer and flushes whenever the channel is empty. A full channel blocks `Emit`, which slows `tools/call` forwarding instead of dropping events | `runProxy`'s deferred `sink.Close()` runs after the relays have stopped. It closes the channel; the writer drains every queued event, flushes, and exits. `Close` waits for it, so no event is lost. An `Emit` after `Close` (from the unjoined stdio relay) is dropped, never a panic |

### `trace` (`cmd/nhi-probe/trace.go`, `internal/trace/pipeline.go`, `shard.go`, `adapter.go`)

```
reader per -input ──▶ [decoders] ──▶ adapter ──Source.Emit──▶ router ──▶ shard × -workers ──▶ Wait: merge
```

| goroutine | count | what it does normally | on Ctrl-C |
|-----------|-------|-----------------------|-----------|
| **input reader** | one per `-input` (`trace.go`, `go func() // one reader per input`) | runs the adapter over the file and calls `Source.Emit` per event, sending batches into the router channel (`-queue` batches; a full channel blocks it) | the adapter returns `context.Canceled` at its next line or chunk. Its deferred `src.Close()` flushes the half-filled batch and sends a done marker, so everything read so far still reaches the graph |
| **line reader** | one per input when `-decode-workers` > 1 (`adapter.go`, `go func() // reader`) | cuts the file into 256-line chunks and sends each to the `jobs` and `order` channels (2 × workers each) | its sends `select` on `ctx.Done()`, so it returns immediately, closing both channels |
| **decoders** | `-decode-workers` per input (`adapter.go`, `go func() // decoder`) | `json.Unmarshal` each chunk in parallel. The adapter consumes chunks in read order | finish the chunk in hand, then exit when `jobs` closes. `EachJSONLine` drains both channels and `wg.Wait()`s for all of them before returning: none outlive the call |
| **router** | 1 (`pipeline.go`, `router.run`) | tracks the watermark, keeps holdings and the correlation index, routes events to shards by session hash | is never cancelled directly. It keeps draining until every source has sent its done marker, which they all do promptly once cancelled. Then `finish()` releases every held proxy record, flushes, and closes the shard channels |
| **session shards** | `-workers` (`shard.go`, `shard.run`) | resolve calls once the watermark passes them, evict idle sessions, and fold results into private counters | when their channel closes, they resolve every pending call and exit. `Wait` joins them, then merges |
| **main** | | `wg.Wait()` for the readers, then `p.Wait()` | writes the graph to stdout with `"partial": true` (a `# PARTIAL` line in text and lineage), then exits **17** |

Measured: stops 23 ms after cancel during a 400k-event replay. Valid JSON,
exit 17 (`TestTraceCtrlC`, which also runs goleak over the package).

### `scan` (`internal/scan/tree.go` for `-path`)

| goroutine | count | on Ctrl-C |
|-----------|-------|-----------|
| **walker** | 1 | `WalkDir` callback returns `ctx.Err()`; the send to `paths` `select`s on `ctx.Done()`. It closes `paths` and exits |
| **workers** | `-workers` | finish the file in hand, then drain `paths` without reading files, and exit when it closes |
| **closer** | 1 | `wg.Wait()` for the workers, then closes `results` |
| **main (collector)** | | drains `results` to the end, sorts, writes the **partial inventory** to stdout and `-out`, exits **17** |

Config-only scans (`-agent`, discovery) are sequential and check ctx before
each file.

### `redact`, `hook`, `replay`

| command | on Ctrl-C |
|---------|-----------|
| `redact` | stops before the next record. Every record written so far is a complete JSON line (**valid partial JSONL**). Exits 1 |
| `hook` | none: it reads one payload, appends one line, and always exits 0 (Claude Code owns its lifetime) |
| `replay` | stops between copies, flushes and closes every gzip file (each is valid), and exits 17 |

### Exit codes

| situation | exit |
|-----------|------|
| success | 0 |
| usage error | 2 |
| runtime error | 1 |
| Ctrl-C or SIGTERM during `scan`, `trace`, `proxy`, `replay` | **17**, after partial output is written |

### Known gaps

- The stdio relay goroutine is not joined. A blocking read on `os.Stdin`
  cannot be interrupted portably, so it ends with the process. It is
  harmless: its events are dropped after `sink.Close`, and goleak passes
  because tests use pipes that close.
- `bedrock-trace` and `openai-agents` buffer one input file before emitting:
  Bedrock needs two passes for agent names, and the OpenAI SDK exports spans
  out of order. Their memory is bounded by file size, not by the pipeline.

### How to demo it

```
go build -o nhi-probe ./cmd/nhi-probe
# stdio: the demo server ignores the terminal's SIGINT, so it is our SIGTERM that stops it
sleep 60 | ./nhi-probe proxy -server demo -events /tmp/ev.jsonl -- sh -c 'trap "" INT; trap "echo got SIGTERM >&2; exit 0" TERM; while :; do sleep 0.1; done'
# press Ctrl-C: "got SIGTERM", then "mcp proxy stopped server_exit=0"; exit 17

# stdio: a server that ignores SIGTERM too is killed after StopGrace (1 s)
sleep 60 | ./nhi-probe proxy -server demo -events /tmp/ev.jsonl -- sh -c 'trap "" INT TERM; while :; do sleep 0.1; done'
# press Ctrl-C: returns after ~1 s, server_exit=-1; exit 17

# HTTP
./nhi-probe proxy -server demo -listen 127.0.0.1:8081 -upstream http://127.0.0.1:9 -events /tmp/ev.jsonl
# press Ctrl-C: "mcp proxy stopped", exit 17
```
