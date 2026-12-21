# Architecture of nhi-probe

This document assumes you know nothing about the problem or the code. Part 1
explains **what** the tool does and why. Part 2 explains the **ideas** it is
built on. Part 3 is the **map** of the code. Part 4 walks **function by
function** from `main()` through every command. Part 5 follows one real call
through the whole system.

---

## Part 1: What problem does this solve?

### The story

AI agents (Claude Code, a Bedrock agent, an OpenAI Agents SDK program…) don't
just chat. They **do things**: create GitHub issues, post to Slack, run cloud
functions. To do those things they need **keys**: a GitHub token, a Slack
token, an AWS role. Those keys belong to no person. They are **non-human
identities (NHIs)**.

Agents also **hand work to each other**: a "supervisor" agent asks a "coder"
agent, which calls the GitHub tool. So when a GitHub issue appears, nobody can
easily answer:

> **Which agent used which key, through which tool call or agent-to-agent hop?**

That is the one question `nhi-probe` answers.

### The three jobs

Think of a building with locked rooms:

| real world | in our world |
|---|---|
| keys | credentials / NHIs (GitHub PAT, Slack token, IAM role) |
| workers | agents (Claude Code, its subagents, Bedrock agents) |
| locked rooms | tools / MCP servers (the GitHub server, a Lambda) |
| key cabinet | config files (`~/.claude.json`, `.mcp.json`…) |
| doorway camera | the proxy |
| work diaries | logs/traces the agents write (hooks, Bedrock trace, OTel) |

`nhi-probe` has three main commands, one per job:

1. **`scan`, the key inventory.** It opens the key cabinets (agent config files)
   and lists every key, which worker it belongs to and which room it opens. It
   never writes the key itself down, only a **fingerprint** (a one-way
   "photo" of the key) and a short hint like `ghp_…abcd`.

2. **`proxy`, the doorway camera.** It stands between an agent and a tool
   server, passes every message through **unchanged**, and writes one note for
   every tool call: who called, which server, which tool, and the fingerprints
   of any keys involved.

3. **`trace`, the detective.** It reads the camera notes, the agents' diaries
   and the key inventory, connects them, and produces the answer:
   `this key → used by this agent → through this chain of agents → on this tool`,
   with how often and when. It also flags dangerous patterns ("risks").

Three helper commands support them:

4. **`hook`**: Claude Code runs this on every tool call, so its "diary" is
   saved (with secrets already removed).
5. **`redact`**: cleans any captured log file, replacing secrets with safe
   markers so the file can be shared or committed.
6. **`replay`**: multiplies real captures into a very large trace input, for
   load-testing `trace`.

A separate program, **`cmd/mcpload`**, is a load generator for the proxy: it
opens many Streamable HTTP sessions against an MCP server (directly or through
`nhi-probe proxy`) and reports `tools/call` latency percentiles.

### The big picture

```
       CONFIG FILES                    RUNTIME                         EVIDENCE
 ~/.claude.json, .mcp.json      agent ──JSON-RPC──▶ MCP server
 Bedrock export bundle                 │    ▲
          │                            ▼    │
          ▼                      ┌──────────────┐   one event per tools/call
     ┌─────────┐                 │ nhi-probe    │ ─────────────▶ proxy.jsonl
     │  scan   │                 │   proxy      │
     └────┬────┘                 └──────────────┘
          │ inventory.json        Claude Code ── hook ──────────▶ hooks.jsonl
          │                       Bedrock / OpenAI / OTel ─────▶ trace files
          ▼                                                         │
     ┌──────────────────────────────────────────────────────────────┴──┐
     │ trace:  adapters ─▶ router ─▶ session shards ─▶ edges + risks   │
     └─────────────────────────────────────────────────────────────────┘
                                   │
                                   ▼
        7fdb5d918081 (github-pat gith…riG4)
        └── supervisor
            └── coder
                └── mcp:github   [direct+implicit, 4 calls, first .. last]
```

---

## Part 2: Ideas you need

**Fingerprint (`nhi` ID).** We run the secret through SHA-256, a one-way
function: the same secret always gives the same 64-hex-character result, but
you cannot get the secret back. The first 12 characters are the **NHI ID**
(e.g. `7fdb5d918081`). Because scan, proxy and trace all fingerprint the same
way, the same key gets the same ID everywhere. **That shared ID is what lets
us join the evidence.**

**Hint.** The first 4 and last 4 characters (`gith…riG4`), shown only for
secrets of 16+ characters, so humans can recognise a key without seeing it.

**Redaction marker.** When a file must keep a secret's place, the secret is
replaced by `[REDACTED nhi:7fdb5d918081 gith…riG4]`. The detectors recognise
this marker and report the **same ID**, so cleaned files give the same answers
as the originals.

**MCP (Model Context Protocol).** The standard way agents talk to tool
servers. Messages are **JSON-RPC**: small JSON objects like
`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_issue","arguments":{…}}}`.
Two transports:
- **stdio**: the agent starts the server as a child process and they exchange
  one JSON message per line over stdin/stdout.
- **Streamable HTTP**: the agent POSTs JSON to a URL; responses may stream back
  as Server-Sent Events (SSE).

**Span / parent span.** Tracing systems give every unit of work an ID (span)
and record which unit started it (parent span). Following parents upward
gives the **chain**: `tool call → coder → supervisor`.

**Three kinds of use** (what trace resolves):
- **Direct**: the key is *on the call itself* (in an HTTP header or a tool argument).
- **Implicit**: the call goes to a server that *holds* the key (e.g. the GitHub
  MCP server was started with `GITHUB_PERSONAL_ACCESS_TOKEN` in its
  environment, or a Lambda runs with an IAM role). The key is never on the
  wire, but calling that server uses it.
- **Delegation**: the chain of agents that led to the call (`supervisor > coder`).

**Adapter.** Every evidence source (proxy events, Bedrock trace, Claude Code
hooks, OpenAI spans, OpenTelemetry) has its own format. An adapter converts
one format into **one common event shape**, so the graph code never cares
where data came from:

```json
{"ts":"...","source":"bedrock-trace","session":"s-91","span":"p-7","parent_span":"p-3",
 "agent":"coder","kind":"tool_call","target":"mcp:github/create_issue","nhi":"a1b2c3"}
```

**Holdings.** "Resource X holds key N." These come from scan (config says the
GitHub server gets this env var) and from proxy (the server process really had
it). Holdings are how implicit use is found.

**Session.** One run of one agent conversation (a Claude Code session, a
Bedrock session, an OpenTelemetry or OpenAI trace). Delegation chains never
cross a session, so `trace` can split the work by session and process
sessions in parallel without sharing anything.

**Watermark.** `trace` reads its inputs as streams, so it cannot wait for "the
end" before deciding anything. The watermark is "the oldest event time any
input may still deliver": each input's newest timestamp minus an allowed
lateness (`-lateness`, default 10 min), taking the smallest over inputs still
open. Anything older than the watermark is considered settled, so a call can
be resolved and an idle session forgotten. This keeps memory bounded on
inputs of any size.

---

## Part 3: The code map

```
cmd/nhi-probe/            the program: reads flags, wires packages together, prints
  main.go                 entry point, Ctrl-C handling, picks the subcommand, exitInterrupted
  scan.go  proxy.go  trace.go  capture.go (hook + redact)  replay.go
  profile.go              -cpuprofile / -memprofile for scan and trace
cmd/mcpload/              load generator for the proxy (Streamable HTTP sessions)

internal/                 the logic (Go forbids importing internal/ from outside this module)
  nhi/                    fingerprints, hints, markers            (no dependencies)
  detect/                 "is this string a secret?"               (uses nhi)
  agentcfg/               the Platform interface + shared JSON helpers
    claudecode/ claudedesktop/ cursor/ vscode/ bedrock/   one package per config format
  platforms/              list of all agentcfg platforms
  scan/                   Scanner: config files × detectors → Inventory; tree.go walks directories
  proxy/                  the MCP proxy: Inspector, kestrelShard, stdio, HTTP, AsyncSink
  trace/                  common Event, Adapter interface + EachJSONLine, streaming pipeline
                          (pipeline.go router, shard.go session shards), graph types, output, Replica
    adapters/             list of all adapters + capture tests
      mcpproxy/ bedrock/ claudehooks/ openaiagents/ otel/ native/   one package per source
```

Dependency direction (arrows = "imports"). Nothing points upward, so there are
no cycles:

```
cmd/nhi-probe ─▶ platforms ─▶ agentcfg/* ─▶ agentcfg
      │      ─▶ scan ──────▶ agentcfg, detect, nhi
      │      ─▶ proxy ─────▶ detect, nhi
      │      ─▶ trace/adapters ─▶ trace/adapters/* ─▶ trace ─▶ scan
      └──────────────────────────────────────────▶ detect ─▶ nhi
```

The two "plug-in" interfaces (see CONTRIBUTING.md for adding one):

```go
// internal/agentcfg/agentcfg.go: how scan reads one agent platform's config
type Platform interface {
    Name() string                         // "claude-code"
    Locate(env Env) []string              // where its config files usually are
    Parse(data []byte) ([]Server, error)  // file bytes → the servers it configures
}

// internal/trace/adapter.go: how trace reads one evidence source
type Adapter interface {
    Name() string                                                          // "bedrock-trace"
    // Parse streams: it calls emit once per normalised event, in input order
    // where the format allows, instead of returning a slice.
    Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(Event)) error
}
```

---

## Part 4: Function-by-function, starting at `main()`

### 4.0 Entry: `cmd/nhi-probe/main.go`

```
main()
 ├─ signal.NotifyContext(SIGINT, SIGTERM) → ctx   (ctx is cancelled on Ctrl-C)
 ├─ go func(){ <-ctx.Done(); stop() }()           (2nd Ctrl-C kills immediately)
 ├─ run(ctx, os.Args[1:], stdin, stdout, stderr)
 └─ os.Exit(code)
```

- **`main()`** creates the root **context**, a cancellation signal passed into
  every long-running function. Pressing Ctrl-C cancels it; every loop checks it
  and stops cleanly.
- **`run(ctx, args, …)`** looks at the first word (`scan`, `proxy`, `trace`,
  `hook`, `redact`, `replay`) and calls the matching `runX` function. It returns 2 (usage
  error) for an unknown command. Because stdin/stdout/stderr are passed in as
  parameters rather than taken from globals, the tests can call `run` with
  in-memory buffers.
- **`newLogger(w, verbose)`** builds a structured logger (`log/slog`) that
  writes `level=… msg=… key=value` to stderr. `-v` turns on debug lines.
- **`listFlag`** is a tiny type that lets a flag be repeated (`-agent a -agent b`).

Every `runX` follows the same shape: **parse flags → validate → build the
objects → do the work → print → return an exit code** (0 ok, 1 runtime error,
2 bad usage, **17 interrupted**). `exitInterrupted = 17`
(`cmd/nhi-probe/main.go:31`) is what `scan`, `proxy`, `trace` and `replay`
return after Ctrl-C or SIGTERM, once their partial output has been written,
so a script can tell "stopped early" from "failed". (`redact` exits 1 on
Ctrl-C; `hook` always exits 0.) CONTRIBUTING.md §2 lists what every goroutine
does on Ctrl-C.

---

### 4.1 `scan`: list the keys in config files

```
runScan (cmd/nhi-probe/scan.go)
 ├─ parseAgentTarget("coder=claude-code:/path")  for each -agent       → scan.Target
 ├─ hostEnv(home, cwd) + scan.DiscoverTargets(platforms.All(), env)   (unless -no-discover)
 ├─ scan.Scanner{Detectors: detect.Default()}.Scan(ctx, targets)       → Inventory
 │    └─ for each target:
 │         ├─ os.ReadFile(path)                    (missing file → skip quietly)
 │         └─ parseConfig(target, bytes)
 │              ├─ target.Platform.Parse(bytes)    → []agentcfg.Server
 │              └─ for each server:
 │                   ├─ ServerCredentials(detectors, server, …)   env / headers / args / URL
 │                   │     └─ detect.Set.Detect(key, value)       → []Finding
 │                   └─ server.Identities (IAM roles)             added without detection
 │         add(byHash, found)                      dedupe by SHA-256
 ├─ if -path DIR (repeatable):  scanner.ScanTrees(ctx, dirs, TreeOptions{…})   (see below)
 │     └─ scan.Merge(inventory, treeInventory)
 ├─ writeJSONFile(-out, inventory)     (mode 0600)
 ├─ writeInventoryText / JSON to stdout   (text adds an "EXPOSED AT REST" table)
 └─ return 17 if Ctrl-C cut the scan short (the partial inventory is still written)
```

**`parseAgentTarget(spec)`** splits `NAME=PLATFORM:PATH`, looks the platform up
with **`platforms.ByName`**, and returns a `scan.Target{Agent, Platform, Path}`.
The agent name is *your* label (e.g. `coder`); it must match the names used
in proxy and hooks so the evidence lines up.

**`hostEnv`** finds your home and current directory. **`DiscoverTargets`** asks
every platform's **`Locate(env)`** where its files usually are, e.g.
claude-code returns `~/.claude.json` and `./.mcp.json`.

**`Scanner.Scan(ctx, targets)`** (`internal/scan/scan.go`) is the core loop
for config files. It is sequential (there are only a handful of configs). For
each file it:
1. checks `ctx.Err()` (stops on Ctrl-C, returning what it has so far);
2. reads the file; a missing file is fine (not every platform is installed),
   while an unreadable or broken file is recorded in `Files` with its error;
3. calls **`parseConfig`**, which runs the **platform's `Parse`** to turn the
   bytes into a list of
   `agentcfg.Server{Name, Command, Args, Env, URL, Headers, Resource, Identities}`
   and then steps 4 and 5 below. `parseConfig` touches no shared state, so the
   tree scan's workers reuse it.

How the platforms parse:
- `claudecode.Platform.Parse` reads top-level `mcpServers` **and** every
  `projects["/path"].mcpServers` in `~/.claude.json` (that is where
  `claude mcp add` puts local-scope servers).
- `cursor`, `claudedesktop` and `vscode` call the shared
  **`agentcfg.ParseMCPServersKey(data, "mcpServers" | "servers")`**. It first
  runs **`StripJSONC`** (removes `// comments`, `/* */` and trailing commas,
  which VS Code allows), then **`DecodeServers`**, which decodes each entry and
  returns them sorted by name, so output is always in the same order.
- `bedrock.Platform.Parse` reads an export bundle (agent + action groups +
  Lambda configs). It returns one server for the agent (holding its service
  role, `Resource: "agent:<name>"`) and one per action group (holding the
  Lambda's execution role and env vars, `Resource: "action:<group>"`).
  `unwrap` accepts both `{"agent":{…}}` (AWS CLI output) and the bare object;
  `unqualified` strips `:3` version suffixes from Lambda ARNs so they match.

4. **`ServerCredentials(set, server, fn)`** looks in four places and reports
   each finding with a **location**:
   - `env` → `set.DetectMap` → location `env:GITHUB_TOKEN`
   - `headers` → `header:Authorization`
   - `args` → **`set.DetectArgv`**, which understands `--token x` and
     `--token=x` → `arg[3]`
   - `URL` → password in `https://user:pass@host` and query params like `?api_key=`
5. `Identities` (IAM role ARNs) are not secrets, so no detector is needed; they
   are fingerprinted directly.
6. **`add(byHash, found)`** is the **deduplication**: one map entry per
   SHA-256. The same PAT in two configs becomes **one** NHI with **two**
   `Wiring` rows `{agent, platform, server, resource, path, location}`.

#### Tree scan: `scan -path DIR` (`internal/scan/tree.go`)

`-path` walks whole directory trees (a repo, a home directory) looking both
for agent configs and for keys sitting in ordinary files.
**`Scanner.ScanTrees(ctx, roots, opt)`** (`tree.go:99`) is a three-stage
pipeline:

```
walker ──paths (bounded)──▶ workers × -workers ──results (bounded)──▶ collector
```

- **walker** (one goroutine): `filepath.WalkDir` over each root, skipping
  `.git` directories and anything that is not a regular file (so symlinks are
  never followed). It sends paths into a channel of `-queue` items (default
  4 × workers); a full channel blocks it.
- **workers**: **`scanFile(path, opt)`** skips files over `-max-file-size`
  (8 MiB) and binary files (a NUL byte in the first 8000 bytes). If
  **`ConfigPlatform(path, platforms)`** recognises the **file name**
  (`.mcp.json`/`.claude.json` → claude-code, `claude_desktop_config.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`), it is parsed with `parseConfig`
  like any config. Every other text file runs `detect.Signatures` (the
  high-confidence formats only; the `Keyed` heuristic is too noisy across a
  repo), and each hit becomes an **`Exposure{nhi, detector, redacted, path,
  line}`**. Workers touch no shared state.
- **collector** (the calling goroutine): the only one that touches the
  inventory. It dedupes config findings with `add`, appends exposures, and at
  the end **sorts** files, NHIs and exposures, so the output is the same for
  any worker count.

Exposures land in **`Inventory.Exposures`**. On Ctrl-C the walker stops,
workers finish the file in hand and drain, and `ScanTrees` returns the
partial inventory with `ctx.Err()`; `runScan` writes it and exits 17.

The result, **`Inventory{Files, NHIs, Exposures}`**, contains fingerprints,
hints and locations, **never secrets**. It is also an input to trace, through
two helpers:
- **`Inventory.Holdings()`** maps resource → NHI IDs, e.g. `mcp:github → [7fdb…]`
  ("the github server holds this key").
- **`Inventory.WiredAgents()`** maps NHI → agents configured with it (used to
  spot "used by an agent that isn't wired to it").

#### How a string is judged to be a secret: `internal/detect`

```
detect.Default() = Set{ Marker, private-key, github-pat, gitlab-pat, anthropic-key,
                        openai-key, aws-access-key-id, slack-token, notion-token,
                        stripe-key, google-api-key, jwt, bearer-token, Keyed }
```

- **`Set.Detect(key, value)`** runs each detector **in order** and keeps a
  finding only if it does not overlap one already found (**`overlaps`**).
  Order matters: `Marker` is first, so a redacted marker is never re-detected
  as a new secret; specific signatures come before the generic `Keyed`; and
  `sk-ant-…` is claimed by Anthropic before OpenAI's `sk-…` can match it.
- **`Regex.Detect`** matches well-known formats (`ghp_…`, `AKIA…`, `xoxb-…`).
  Each signature also lists **`Keywords`**, literals every match must contain
  (`ghp_`, `AKIA`, `eyJ`…; `FoldKeywords` makes them case-insensitive, used
  for `bearer`). **`mayMatch`** checks for them with a plain substring search
  first and skips the regex entirely when none is present, which is almost
  always. Go's regexp cannot do this itself for patterns starting with `\b`.
  This made the tree scan about 8.4× faster with identical findings
  (`FuzzKeywordPrefilter` checks that the prefilter never changes a result).
- **`Keyed.Detect`** is the fallback for opaque secrets. If the **key name**
  looks like a credential (`*TOKEN*`, `*SECRET*`, `password`, `api_key`,
  `authorization`…) and the value has 8+ characters, the value counts as a
  secret, unless it is a placeholder (**`isPlaceholder`**: `${VAR}`, `$VAR`,
  `<your-key>`, "changeme"…), a path (**`isPath`**: `SSH_AUTH_SOCK=/run/…`)
  or a number (**`isNumeric`**: `max_tokens=100000`).
- **`Marker.Detect`** recognises `[REDACTED nhi:<id> <hint>]` and returns a
  finding that carries that ID instead of hashing the text.
- **`Finding.Fingerprint()` / `Hint()`** are how everyone gets the ID and hint.
  Raw secret text never leaves a `Finding` except into `nhi.Of` / `nhi.Hint`.
- **`Set.WalkJSON(prefix, value, fn)`** visits every string inside decoded
  JSON and passes its **path** (`params[0].token`). **`leafKey`** takes the last
  name in the path (`token`) so `Keyed` can judge it. **`childPath`**
  understands two common shapes where the real key is *data*:
  `{"name":"token","value":"…"}` (Bedrock parameters) and
  `{"key":"x","value":{"stringValue":"…"}}` (OpenTelemetry attributes).
- **`Set.RedactJSON` / `RedactString`** use the same walk but **replace** each
  secret with `nhi.Marker(secret)`.

`internal/nhi`:
- **`Of(secret)`** → `Fingerprint{ID: first 12 hex, SHA256: full}` (whitespace trimmed).
- **`Hint(secret)`** → `ghp_…abcd`, or `****` if under 16 characters.
- **`Marker(secret)`** → `[REDACTED nhi:<ID> <hint>]`.

---

### 4.2 `proxy`: watch tool calls without changing them

```
runProxy (cmd/nhi-probe/proxy.go)
 ├─ open -events file (append, 0600)   (default: stderr; stdout carries MCP)
 ├─ sink := proxy.NewAsyncSink(bufio 64 KiB writer, -queue 4096, onError)
 │    defer sink.Close()                               flushes every queued event
 ├─ insp := &proxy.Inspector{Detectors, Sink: sink}
 ├─ if -listen/-upstream:  serveHTTP(...)            (Streamable HTTP mode)
 └─ else:                  proxy.RunStdio(ctx, cfg, insp, stdin, stdout, stderr)
    → exit 17 when a signal stopped it (stdio: the server's own code otherwise)
```

Both modes share the **`Inspector`** (`internal/proxy/inspect.go`), which
looks at client→server messages, and the per-session state type
**`kestrelShard`**.

**`kestrelShard`** = one session's memory:
`id` (session label), `transport` (`stdio`/`http`), `server` (e.g. `github`),
`client` (agent name, learned from `initialize` if not given with `-client`),
and `held` (credentials the server process holds for the whole session).
`setClientIfUnknown` and `clientName` guard `client` with a mutex because HTTP
requests for one session can arrive concurrently.

**`Inspector.Inspect(shard, body, headers)`**:
1. **`decodeMessages(body)`** accepts one JSON-RPC message or a batch `[…]`;
   anything that isn't JSON-RPC is ignored (the proxy observes, it never blocks).
2. On `initialize`, it stores `clientInfo.name` in the shard.
3. On `tools/call`, it builds an event with **`toolCallEvent`** and sends it to
   the `Sink`. All other methods are ignored.

**`toolCallEvent`** collects credentials from three places:
- `shard.held`: keys in the server's **environment / launch args** (`env:…`, `launch-arg[i]`)
- **`headerCredentials(headers)`**: `header:Authorization` (HTTP only)
- `Detectors.WalkJSON(arguments)`: `arg:token` (keys passed as tool arguments)

It also sets `Span` (a random ID from **`newSpanID`**) and `ParentSpan` from
**`parentSpan(meta, headers)`**: the caller's span taken from
`_meta.nhi-probe/parent_span`, `_meta.traceparent`, or the HTTP `traceparent`
header (**`traceparentSpan`** extracts the 16-hex parent ID from
`00-<trace>-<span>-<flags>`). **`traceID(meta, headers)`** takes the 32-hex
trace ID from the same `traceparent` and stores it as `trace_id`. Together
they are how a proxy event joins the agent's own trace tree: trace uses
`trace_id` as the call's session (see 4.3).

**`AsyncSink`** (`internal/proxy/event.go`) separates request handling from
file I/O:
- **`Emit(event)`** puts the event on a bounded channel (`-queue`, default
  4096) and returns. If the channel is full, `Emit` **blocks**. That is
  backpressure: tool calls slow down instead of events being dropped or memory
  growing without limit.
- **`run`**, the one writer goroutine, JSON-encodes each event into the
  buffered writer and **flushes whenever the channel is empty**. At low load
  each event reaches the file at once; at high load many events go out in one
  large write.
- **`Close()`** closes the channel, waits for the writer to drain and flush,
  and makes any later `Emit` a no-op. That matters in stdio mode, where the
  relay goroutine is never joined and may still call `Inspect` during
  shutdown.

(`JSONLSink`, a mutex-guarded synchronous writer, still exists in the package
but the command no longer uses it.)

#### stdio mode: `RunStdio` (`internal/proxy/stdio.go`)

```
RunStdio
 ├─ exec.CommandContext(ctx, server command...)
 │     cmd.Stdout = our stdout   ← server→agent bytes go straight through, untouched
 │     cmd.Cancel = SIGTERM, cmd.WaitDelay = 1s   ← polite stop on Ctrl-C, then kill
 ├─ cmd.Start()
 ├─ shard := newShard(…, EnvCredentials(detectors, env, argv))   ← "held" keys
 ├─ go relayLines(stdin → server stdin, observe = insp.Inspect)  ← agent→server
 ├─ cmd.Wait()
 └─ return server's exit code (or ctx error after Ctrl-C)
```

- **`EnvCredentials(set, environ, argv)`** splits `KEY=VALUE` pairs and scans
  them (`env:KEY`), plus the launch arguments (`launch-arg[i]`). This is
  how the proxy proves the GitHub server **holds** the PAT.
- **`relayLines(src, dst, observe)`** reads one line from the agent, **writes it
  to the server first**, then calls `observe` (Inspect). Forwarding before
  inspecting means the proxy never delays or changes the protocol.
- **`exitCode(err)`** turns the process result into a number.

#### HTTP mode: `serveHTTP` + `HTTPProxy` (`internal/proxy/http.go`)

```
serveHTTP
 ├─ NewHTTPProxy(upstreamURL, server, client, insp, log)
 │     httputil.ReverseProxy: rewrites Host, FlushInterval=-1 (SSE streams live),
 │     ModifyResponse = bindSession, ErrorHandler = 502
 ├─ go func(){ <-ctx.Done(); srv.Shutdown(1.5s) … close(stopped) }()
 ├─ srv.ListenAndServe()
 ├─ <-stopped
 └─ return 17                     (only cancellation stops the server)
```

**`HTTPProxy.ServeHTTP(w, r)`** runs once per request, on many goroutines at
once:
1. **`shardFor(Mcp-Session-Id)`** finds the session's shard (or makes a new
   one). Session IDs are hashed by **`sessionLabel`** so raw IDs never reach logs.
   The map lives in a **`sessionTable`** (`http.go:41`): 64 stripes, each its
   own mutex and map, picked by an FNV hash of the session ID. Requests for
   different sessions almost never wait on the same lock, and there is no
   global lock on the request path.
2. For POST: read the body (max 8 MiB, else 413), put it back so it can be
   forwarded **byte-for-byte**, and `Inspect(shard, body, r.Header)`.
3. `ReverseProxy` forwards the request and streams the response back.
4. On DELETE (session end): forget the shard (`sessions.remove`).

**`bindSession(resp)`**: the server assigns the session ID in its response to
`initialize`. This hook files the shard (which has just learned the client
name) under that new ID (`sessions.bind`), so later requests in the session
find it.

To measure what the proxy costs, **`cmd/mcpload`** drives a real MCP server
over Streamable HTTP with many concurrent sessions (`-sessions`, `-calls`)
and prints `tools/call` latency percentiles; run it once against the server
and once against the proxy in front of it. `TestHTTPProxyConcurrentSessions`
(`internal/proxy/load_test.go`) is the in-process version.

---

### 4.3 `trace`: connect the evidence

`trace` is built to read inputs far larger than memory. Nothing waits for the
whole file: adapters **stream** events, a **pipeline** of goroutines resolves
calls as soon as the watermark (Part 2) says they are settled, and only small
**counters** are kept.

```
runTrace (cmd/nhi-probe/trace.go)
 ├─ registry := adapters.All(detect.Default())        name → Adapter
 ├─ parse -input SOURCE=PATH (repeatable), -inventory, -alias FROM=TO
 ├─ p := trace.NewPipeline(Options{Inventory, SharedThreshold, CorrelateWindow, Aliases,
 │                                  Workers, Queue, Lateness, SessionIdle}, len(inputs))
 ├─ dctx := trace.WithDecodeWorkers(ctx, -decode-workers)
 ├─ for each input i:  go func() {                    ← one reader goroutine per input
 │     src := p.Source(i); defer src.Close()
 │     streamFile(dctx, adapter, path, log, src.Emit)
 │        ├─ os.Open, gzip.NewReader if the path ends in .gz
 │        └─ trace.Stream(ctx, adapter, r, log, emit)
 │              └─ adapter.Parse(ctx, r, log, func(e){ e.Validate() ok → emit(e) })
 │   }()
 ├─ wg.Wait();  g := p.Wait()                         merged Graph
 ├─ if ctx was cancelled: g.Partial = true            (output still written)
 ├─ trace.WriteText | WriteJSON | WriteLineage
 └─ return 0, or 17 (exitInterrupted) after Ctrl-C
```

Flags beyond the obvious ones:

| flag | default | meaning |
|---|---|---|
| `-workers` | GOMAXPROCS | number of session shards; output is identical for any value |
| `-decode-workers` | 2 | JSON decode goroutines per input (`EachJSONLine`) |
| `-queue` | 64 | batches buffered between stages; a full queue blocks the stage before it |
| `-lateness` | 10m | how far out of order (in event time) one input may be |
| `-session-idle` | 30m | forget a session this long (event time) after its last event |
| `-correlate-window` | 2s | merge span-less proxy calls into the same call from another source (0 disables) |
| `-cpuprofile`, `-memprofile` | | write pprof profiles (`profile.go`) |

All inputs are read **concurrently**, one goroutine each. If one input fails,
its deferred `src.Close()` still tells the pipeline it is finished, so the
others complete. On Ctrl-C each adapter returns `context.Canceled` at its next
record, `Close` flushes what was read, and the graph of everything read so far
is written with `"partial": true` (a `# PARTIAL` line in text and lineage
output) before exiting 17.

#### Step A: adapters turn each source into common Events

Adapters do not return a slice: **`Parse(ctx, r, log, emit)`** calls `emit`
for each event as soon as it has it. **`trace.Stream`** (`adapter.go:195`)
wraps `Parse`, runs **`Event.Validate()`** on each event, logs and drops
failures, and passes the rest on. **`trace.Load`** (`adapter.go:210`) is
`Stream` that collects into a slice; tests and `replay` use it.

Most adapters read line by line through **`trace.EachJSONLine[T]`**
(`adapter.go:54`), a generic helper that decodes each line into a struct,
**logs and skips** bad lines (with the line number), and stops if `ctx` is
cancelled. JSON decoding is the expensive part, so when the context carries
**`WithDecodeWorkers(ctx, n)`** with `n > 1` it decodes in parallel but still
delivers in order:

```
reader goroutine ──jobs (2n chunks)──▶ n decoder goroutines
       │                                    │ fill chunk, close(chunk.decode)
       └──order (2n chunks)──▶ caller: for each chunk in read order,
                                       wait for chunk.decode, then fn(value) per line
```

The reader cuts the input into 256-line chunks and sends each chunk to both
channels. Decoders take whichever job is next. The caller walks `order`, so
records reach the adapter in file order no matter which decoder finished
first. Both channels are bounded, so a slow adapter stops the reader
(backpressure). On cancellation `EachJSONLine` drains both channels and waits
for every goroutine before returning. With `n = 1` it is a plain sequential
loop. The exception is `otel`, which uses a streaming `json.Decoder` because
its files may be pretty-printed.

| adapter (package) | reads | key functions and what they do |
|---|---|---|
| `mcp-proxy` (`mcpproxy`) | our proxy's events | `Parse` streams: each call → `tool_call` with `agent=client`, `target=mcp:<server>/<tool>`, one event per on-the-call key; keys the server **holds** (`isHeld`: `env:`/`launch-`) → one `holds` event per (server, key). The session is the event's **`trace_id`** when the caller propagated a `traceparent`, so the call lands in the same session as the agent's own spans; otherwise the proxy's session label |
| `bedrock-trace` (`bedrock`) | Bedrock `InvokeAgent` trace parts | **buffers the file, then emits**: `decodePart` (accepts bare or `{"trace":…}`-wrapped records); **pass 1** learns agent names from collaborator invocations (a name can appear after its first use); **pass 2**: `aliasChain` gives the caller chain, `hopSpan` makes one synthetic span per hop (`agent_invoke` events, so `supervisor → coder` links exist), `targetOf` gives `action:<group>/<fn>` or `kb:<id>`, `directNHIs` scans action parameters; `agentIDFromArn` names agents with no known name (`agent/ABC123`, renameable with `-alias`) |
| `claude-hooks` (`claudehooks`) | lines written by `nhi-probe hook` | `Parse` **streams in one pass**. A call fires PreToolUse then PostToolUse; a `pending` map of `tool_use_id`s with a Pre and no Post yet makes the Post a no-op, and a Post with no captured Pre still counts, so each call is one event. `builder.agentOf` makes the main agent's span `cc:<session>` and a subagent span `cc:<session>:<type>` from `agent_type`/`agent_id`, emitting their `agent_invoke` on first sight; `Task`/`Agent` tool calls become `agent_invoke` (delegation); `toolCall` makes `tool_call` events with keys found in `tool_input` |
| `openai-agents` (`openaiagents`) | `span.export()` lines | **buffers the file grouped by trace, then emits** trace by trace (sorted by trace ID): `convertTrace` sorts spans by start time, `agentSpan` finds each span's enclosing agent, **re-links handoffs** (the SDK starts the receiving agent at the top level, so we attach it to the agent that handed off), `agent` span → `agent_invoke`, `function` span → `tool_call` (`mcp_data.server` → `mcp:<server>/…`), `directNHIs` scans the arguments. Session = trace ID |
| `otel` (`otel`) | OTLP/JSON trace export | streams request by request: `attrs` flattens attributes; `convert`: `gen_ai.operation.name` `invoke_agent` → `agent_invoke`, `execute_tool` → `tool_call` (via `trace.ToolTarget`), anything else → structural `span` so chains stay connected. Session = **trace ID** (the span tree is per trace), falling back to `session.id` / `gen_ai.conversation.id` |
| `events` (`native`) | already-normal events | `Parse` only (`EachJSONLine` straight into `emit`), e.g. hand-written `holds` facts or `replay` output |

Shared helpers in `internal/trace`:
- **`ToolTarget(tool, server)`**: `mcp__github__create_issue` → `mcp:github/create_issue`; otherwise `tool:<name>`.
- **`Resource(target)`**: `mcp:github/create_issue` → `mcp:github` (the thing that can *hold* keys).
- **`Time` / `ParseTime`** accept RFC 3339 and Python's date formats.
- **`Event.Validate()`** checks what each `kind` needs (e.g. `tool_call` needs
  `ts`, `agent`, `target`); **`Stream`** drops failures with a warning.

#### Step B: the streaming pipeline (`internal/trace/pipeline.go`, `shard.go`)

```
Source.Emit ──batches──▶ router ──batches by session──▶ shard 0..N-1 ──▶ Wait: merge
(one per input)          (1 goroutine)                  (-workers goroutines)
```

Every arrow is a channel of `-queue` batches (512 events per batch). A full
channel blocks the sender, so a slow stage slows the inputs instead of
growing memory.

**`NewPipeline(opt, sources)`** (`pipeline.go:61`) fills in defaults, starts
`Workers` shard goroutines and one router goroutine, and makes one `Source`
per input.

**`Source.Emit(e)`** (`pipeline.go:107`) applies **`alias`** (renames agents
and `agent:` targets, e.g. `agent/ABC → supervisor`), appends to a batch, and
sends the batch to the router when full. **`Source.Close()`** sends the last
partial batch and a "done" marker.

**The router** (`router.run`, `pipeline.go:228`) is the only goroutine that
sees every event. It owns the small global state and sends everything else
on:
- **`accept(src, e)`** updates that source's newest timestamp, counts events
  already behind the watermark as **late** (a statistic), and then:
  - `holds` events go into the **`holdings`** map (resource → NHIs) and stop
    there;
  - a `tool_call` **without** a parent span (proxy calls over stdio carry
    none) is an **orphan**: it is held in an `orphanGroup` (all events of
    that call) on a heap ordered by time, not routed yet;
  - a `tool_call` **with** a parent span is remembered as an **anchor** for
    its target, then routed like every other event.
- **`watermark()`** = min over still-open sources of (newest ts) −
  `Lateness`. A source that has sent nothing yet holds it back; finished
  sources no longer count. With `Lateness < 0` there is no watermark at all:
  everything is held until the end.
- **`advance()`**, after every batch: if the watermark moved,
  - **`releaseOrphans`** pops every orphan whose `ts + CorrelateWindow` the
    watermark has passed, **oldest first**, calls **`match`**, and routes its
    events. **`match`** picks the **nearest unused anchor** with the same
    target from a **different source** within the window (ties go to the
    smaller key). The orphan's events adopt the anchor's source, session,
    span, parent and agent. Result: credentials from the proxy plus the chain
    from the hooks, counted as **one** call. (This replaces the old batch
    `correlate()`; `correlate.go` now only holds `DefaultCorrelateWindow` and
    the explanation.)
  - **`gcAnchors`** drops anchors older than `wm − 2 × window`; no pending or
    future orphan can reach them.
  - only then is the watermark **published** to shards. `published` trails
    `wm` while orphans are being released, so no shard resolves a call before
    the merged proxy records for it have arrived.
- **`route(e)`** picks the shard with **`shardOf(session)`** = FNV-32a hash of
  the session ID mod `Workers`. All events of a session go to the same shard,
  so shards share nothing and take no locks.
- When every source is done, **`finish()`** releases all remaining orphans,
  flushes, and closes the shard channels.

**A shard** (`shard.run`, `shard.go:77`) owns a disjoint set of sessions:
- **`add(e)`** files the event in its session: the span index (`span →
  {agent, parent, NHIs seen on it}`, merged order-independently by `pick`
  when two sources report the same span), and for `tool_call` /
  `agent_invoke`, the **pending call** for its **`callKey`**
  (`source|session|span`, so several events for one call, one per credential,
  are one call). New calls go on a heap ordered by time. An event for a call
  already resolved is counted as **dropped** (`-lateness` was too small;
  `runTrace` warns).
- **`resolveReady()`**: when the watermark passes a call's `ts + 2 ×
  CorrelateWindow` (a merged proxy record can arrive up to that late), the
  call is resolved.
- **`resolve(call)`** (`shard.go:172`):
  - **`chain(sess, e)`** follows `ParentSpan` upward through the session's
    span index, collecting agent names, guarding against loops, then reverses
    them: `[supervisor, coder]`. **`appendHop`** skips repeats (`coder, coder`
    → `coder`). Chains are resolved **within one session**.
  - the path is the chain plus, for tool calls, the resource:
    `supervisor > coder > mcp:github`.
  - it adds one to the **implicit** counter for `(resource, agent, path)` and
    one to the **direct** counter for every NHI on the call
    `(nhi, resource, agent, path)`, widening first/last seen.
  - **`passthrough(sess, e)`** walks up the parents: if an **ancestor span run
    by a different agent** carried the **same NHI directly**, the key was
    passed between agents, and `(nhi, from, to)` goes into a **passthrough
    set**.
- **`evictIdle()`**: sessions with nothing pending whose last event is more
  than `SessionIdle` behind the watermark are dropped, which bounds memory on
  long inputs.
- When its channel closes, the shard resolves every remaining call.

The counters (`accum`) are sums, min/max times and sets, all **commutative**:
merging shards in any order or split gives the same totals.

**`Pipeline.Wait()`** (`pipeline.go:92`) waits for the router and the shards,
then **`merge()`** (`pipeline.go:428`):
- adds the inventory's holdings (`Inventory.Holdings`) to the router's;
- sums every shard's counters;
- turns each direct counter into a **direct** edge `(NHI, agent, path)`;
- resolves **implicit** use only now, against the **final** holdings: a call
  to resource R is an implicit use of every NHI R holds. Calls that also
  carried that NHI directly are subtracted, so they are not counted twice.
  (Doing this at the end means a `holds` fact that arrives after the call
  still counts.)
- sorts edges by NHI, path, agent, so output is identical every run;
- **`finishRisks`** (`graph.go:148`):
  - `shared_nhi`: an NHI used by ≥ `SharedThreshold` (3) agents;
  - `unused_nhi`: in the inventory but no edges;
  - `unwired_use`: the agent using it isn't among its `WiredAgents`;
  - plus the passthroughs; all sorted.

The returned **`Graph{Partial, Edges, Risks, Stats}`** carries `Stats`
(events, late, dropped, calls, peak sessions) for the debug log; it is tagged
`json:"-"` because it depends on timing and worker count. The edges and risks
do not: `TestOutputIdenticalForAnyWorkerCount`
(`internal/trace/pipeline_test.go:107`) checks that.

**`trace.Build(events, opt)`** (`graph.go:135`) is kept for tests and small
in-memory uses. It is a wrapper: it sets `Lateness = -1` (no watermark: hold
everything until the end, so event order does not matter), runs the pipeline
with one source, and returns `Wait()`.

#### Step C: output (`internal/trace/report.go`)

- **`WriteText`**: a table of edges, then the risks.
- **`WriteJSON`**: `{"edges":[…], "risks":[…]}`, plus `"partial": true` when
  the run was interrupted (`Stats` is never written).
- `WriteText` and `WriteLineage` start with a `# PARTIAL: interrupted…` line
  in that case.
- **`WriteLineage(g, LabelsFrom(inventory))`**: builds a tree per NHI from the
  edges' paths (each `>` is one level) and prints it with `├──`/`└──`. Leaves
  show `[uses, calls, first .. last]`.

---

### 4.4 `hook`: record Claude Code's diary

Claude Code runs `nhi-probe hook -agent coder -out file` and pipes in a JSON
payload for each tool call. **`runHook`** (`cmd/nhi-probe/capture.go`) **always
exits 0 and prints nothing** so it can never break the agent.
**`appendHook`** opens the file in append mode and calls
**`claudehooks.Capture`**, which:
1. reads at most 4 MiB;
2. drops `tool_response` (large, and may contain data);
3. **redacts** everything with `RedactJSON` (secrets become markers);
4. adds `ts` (hook payloads have no time) and `agent`;
5. writes **one line** in a single write.

### 4.5 `redact`: clean any capture

**`runRedact`** → **`redactStream(ctx, r, w, set)`**: a `json.Decoder` reads
JSON values one after another (one per line or concatenated), `UseNumber`
keeps numbers exact, `RedactJSON` swaps secrets for markers, and each value is
written back as one line. It checks `ctx` between records, so a Ctrl-C leaves a
valid, partial file (and exits 1).

### 4.6 `replay`: multiply real captures for load tests

**`runReplay`** (`cmd/nhi-probe/replay.go`) loads real captures with
`trace.Load` (each through its own adapter), then writes copies of them until
`-events` (default 10 million) events have been written, round-robin across
`-files` gzipped files `replay-NN.jsonl.gz` in the `events` format. Each copy
comes from **`trace.Replica(events, n, shift)`** (`internal/trace/replay.go`):
session, span and parent IDs get a `~n` suffix so copies never share a call
or a chain, and timestamps move forward by `n × shift` (the captures' time
span plus `-gap`) so copies follow each other like later runs. `holds` events
are kept only in copy 0. Correlated proxy and hook records shift together, so
they still match. The output feeds `trace -input events=…` (`.gz` is read
directly) to measure throughput and memory; correctness is judged on the
original captures. On Ctrl-C it stops between copies, closes every gzip file
cleanly and exits 17.

---

## Part 5: One real call, end to end

This is the call made in this lab: Claude Code ran GitHub's
`search_repositories` through the proxy.

1. **Setup.** `~/.claude.json` contains, for the lab project:
   ```
   github: command=nhi-probe, args=[proxy -server github -client coder -events ~/sg/proxy.jsonl -- npx … server-github],
           env={GITHUB_PERSONAL_ACCESS_TOKEN: <PAT>}
   ```
2. **Claude Code starts the server.** It actually starts `nhi-probe proxy`
   with the PAT in its environment. `runProxy` → `RunStdio` starts
   `npx … server-github` as a child (same environment, so the real server gets
   the PAT). `EnvCredentials` finds the PAT (`github-pat`,
   `env:GITHUB_PERSONAL_ACCESS_TOKEN`) and `CLAUDE_CODE_MESSAGING_TOKEN`
   (`keyed-secret`), and stores both in the `kestrelShard` as **held**.
3. **The agent calls the tool.** Claude Code writes
   `{"method":"tools/call","params":{"name":"search_repositories",…}}` to the
   proxy's stdin. `relayLines` forwards it to the server, then `Inspect` →
   `toolCallEvent` → `AsyncSink.Emit` queues it, and the sink's writer
   goroutine appends:
   ```
   {"client":"coder","server":"github","tool":"search_repositories",
    "credentials":[{"nhi":"7fdb5d918081","where":"env:GITHUB_PERSONAL_ACCESS_TOKEN"}, …]}
   ```
   The server's answer flows straight back to Claude Code through the shared stdout.
4. **Scan.** `nhi-probe scan -agent coder=claude-code:~/.claude.json` →
   `claudecode.Parse` finds the `github` server under `projects[…]` →
   `ServerCredentials` → `env:GITHUB_PERSONAL_ACCESS_TOKEN` → **the same ID
   `7fdb5d918081`** (same SHA-256), wired to agent `coder`, resource `mcp:github`.
5. **Trace.** `nhi-probe trace -inventory inv.json -input mcp-proxy=proxy.jsonl`:
   - the `mcpproxy` adapter makes `holds(mcp:github, 7fdb…)` and
     `tool_call(coder → mcp:github/search_repositories)`;
   - the router keeps `holds` in its holdings map. The call has no parent
     span (stdio), so it waits as an orphan; there is no other source to
     match, so once the input ends `finish` routes it unchanged to its
     session's shard;
   - the shard's `resolve` counts one implicit use of
     `(mcp:github, coder, coder > mcp:github)`; the call carries no NHI
     itself, so no direct count;
   - `merge`: `mcp:github` **holds** `7fdb…` (from the proxy and the
     inventory), so that counter becomes an **implicit** edge for `7fdb…`;
   - `coder` is wired to it, so there is no `unwired_use`; one agent, so no `shared_nhi`.
   ```
   NHI           AGENT  PATH                USE       CALLS
   7fdb5d918081  coder  coder > mcp:github  implicit  1
   ```
6. **With hooks enabled** (README), the hook record of the same call carries
   the subagent chain. The router's `match` merges the proxy call into it
   (same target, other source, within 2 s), the merged events go to the hook
   session's shard, and the path becomes `coder > reviewer > mcp:github`.

---

## Where to look when…

| you want to… | look at |
|---|---|
| add a secret format | `internal/detect/signatures.go` (`Signatures`, `Default`) |
| support a new agent's config files | new package in `internal/agentcfg/`, register in `internal/platforms` |
| support a new log/trace source | new package in `internal/trace/adapters/`, register in `adapters.go` |
| change what counts as a risk | `finishRisks` in `internal/trace/graph.go`, `shard.passthrough` in `internal/trace/shard.go` |
| change how proxy and hook records are matched | `router.match` / `releaseOrphans` in `internal/trace/pipeline.go` (window: `correlate.go`) |
| change how a call's chain and counts are resolved | `shard.resolve` / `chain` in `internal/trace/shard.go`, `Pipeline.merge` in `pipeline.go` |
| make trace faster or leaner | `-workers`, `-decode-workers`, `-queue`, `-lateness`, `-session-idle`, `-cpuprofile`/`-memprofile`; inputs from `nhi-probe replay` |
| load-test the proxy | `cmd/mcpload`, `internal/proxy/load_test.go` |
| scan a repo for keys at rest | `scan -path DIR`, `ScanTrees` in `internal/scan/tree.go` |
| understand Ctrl-C (exit 17) | CONTRIBUTING.md §2 |
| see it all run | `cmd/nhi-probe/main_test.go` (`TestEndToEnd`), `capture_test.go` (`TestHooksAndProxyCorrelate`), `interrupt_test.go` (`TestTraceCtrlC`, `TestScanCtrlCExits17`), `internal/trace/pipeline_test.go` (`TestOutputIdenticalForAnyWorkerCount`) |
