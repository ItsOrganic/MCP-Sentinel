# MCP-Sentinel

**Non-human identity (NHI) security and observability for agentic AI.**

MCP-Sentinel discovers the credentials wired into AI agents and MCP servers,
observes every tool call through a transparent MCP proxy, and builds a
credential lineage graph across local and cloud agents. It answers one
question on real agents with real data: **which agent used which credential,
through which tool call or agent-to-agent hop?**

The CLI is `nhi-probe`.

Secrets are identified by SHA-256 fingerprint (`nhi` = first 12 hex chars) and
are never printed. Displays and captures use a fingerprint marker such as
`[REDACTED nhi:0dc84a8208e3 ghp_…a9Zq]` (first 4 and last 4 characters), which
every adapter resolves back to the same NHI.

```
go install github.com/ItsOrganic/MCP-Sentinel/cmd/nhi-probe@latest   # Go 1.25
# or, from a checkout:
go build ./cmd/nhi-probe
go test -race ./...
```

| command  | what it does |
|----------|--------------|
| `scan`   | inventory credentials wired into agent configs (local MCP configs and Bedrock agents) |
| `proxy`  | transparent MCP proxy (stdio and Streamable HTTP), one event per `tools/call` |
| `trace`  | consumption graph from proxy, cloud and local signals; `--lineage` tree |
| `hook`   | Claude Code hook command: captures each tool call, redacted at source |
| `redact` | rewrite any JSON/JSONL capture with fingerprint markers |

## scan

```
nhi-probe scan                                      # default locations of every local platform
nhi-probe scan -no-discover \
  -agent coder=claude-code:$HOME/.claude.json \
  -agent supervisor=bedrock:raw/supervisor.bundle.json \
  -out results/inventory.json
```

Platforms: `claude-code`, `claude-desktop`, `cursor`, `vscode`, `bedrock`.
A Bedrock bundle comes from `scripts/export-bedrock-agent.sh AGENT_ID`. It
inventories the agent's service role (held by `agent:<name>`), each action
group's Lambda execution role, and secrets in the Lambda environment (held by
`action:<group>`).

## proxy

Relays JSON-RPC byte for byte. Each `tools/call` emits client, server, tool and
credential fingerprints: `env:`/`launch-arg[i]` (held by the server process)
and `header:`/`arg:` (carried on the call).

```
# stdio: the agent's MCP config runs this instead of the server
nhi-probe proxy -server github -client coder -events captures/mcp-proxy/run1.jsonl \
  -- npx -y @modelcontextprotocol/server-github

# Streamable HTTP
nhi-probe proxy -server github -listen 127.0.0.1:8081 -upstream https://api.githubcopilot.com -events proxy.jsonl
```

Proxy events contain fingerprints only and can be committed as-is.

## trace

```
nhi-probe trace -inventory results/inventory.json \
  -input mcp-proxy=captures/mcp-proxy/run1.jsonl \
  -input claude-hooks=captures/claude-hooks/run1.jsonl \
  -input bedrock-trace=captures/bedrock-trace/run1.jsonl \
  -alias agent/ABC123=supervisor \
  [--lineage | -json]
```

| source          | signal | kind |
|-----------------|--------|------|
| `mcp-proxy`     | `nhi-probe proxy` events | proxy |
| `bedrock-trace` | Bedrock Agents `InvokeAgent` trace parts, incl. multi-agent `callerChain` | cloud |
| `openai-agents` | OpenAI Agents SDK spans (`span.export()` per line, via `scripts/openai_agents_capture.py`), incl. handoffs | cloud |
| `claude-hooks`  | Claude Code hook captures from `nhi-probe hook` | local |
| `otel`          | OTLP/JSON trace export (GenAI semantic conventions) | local |
| `events`        | events already in the normalised format | any |

Each adapter normalises records to:

```json
{"ts":"...","source":"bedrock-trace","session":"s-91","span":"p-7","parent_span":"p-3",
 "agent":"coder","kind":"tool_call","target":"mcp:github/create_issue","nhi":"a1b2c3"}
```

`kind` is `tool_call`, `agent_invoke`, `holds` (a resource holds an NHI at rest)
or `span` (structural link only). The graph resolves:

- **direct** use: the NHI is on the call;
- **implicit** use: the call reaches a resource holding it (MCP launch env,
  Lambda execution role, an agent's service role);
- **delegation**: `parent_span` followed across agent hops (`supervisor > coder > mcp:github`);
- **linking proxy calls**: the proxy takes the caller's span from
  `_meta.traceparent` or the HTTP `traceparent` header (Claude Code sends the
  header on outbound HTTP MCP requests when its beta tracing is on). Without
  one, a proxy call is **correlated**: merged into the same call seen by an
  agent-side source (same target, nearest timestamp within `-correlate-window`,
  default 2s). The proxy supplies the credentials; the hooks supply the chain.

Risks: `token_passthrough`, `shared_nhi` (3 or more agents), `unused_nhi`
(scanned, never used), `unwired_use` (used by an agent not wired to it).
Output is one edge per (NHI, agent, path) with calls, first seen and last seen.

## Lab capture workflow

1. **Claude Code hooks** in `.claude/settings.local.json` of the lab project.
   Payloads are redacted before they reach disk:

   ```json
   {"hooks": {
     "PreToolUse":   [{"matcher": "*", "hooks": [{"type": "command", "command": "/abs/path/nhi-probe hook -agent coder -out /abs/path/captures/claude-hooks/run1.jsonl"}]}],
     "PostToolUse":  [{"matcher": "*", "hooks": [{"type": "command", "command": "/abs/path/nhi-probe hook -agent coder -out /abs/path/captures/claude-hooks/run1.jsonl"}]}],
     "SubagentStop": [{"hooks": [{"type": "command", "command": "/abs/path/nhi-probe hook -agent coder -out /abs/path/captures/claude-hooks/run1.jsonl"}]}]
   }}
   ```

2. **Cloud agent.** AWS now lists Bedrock Agents as "Classic, no longer open to
   new customers". If your account can't create one, use the OpenAI Agents SDK:
   register `scripts/openai_agents_capture.py`'s `JSONLSpanWriter` with
   `add_trace_processor`, then `nhi-probe redact` the output into
   `captures/openai-agents/`.

   **Bedrock**: `scripts/capture-bedrock-trace.py AGENT ALIAS SESSION "prompt" >> raw/bedrock-trace.jsonl`,
   then `nhi-probe redact -in raw/bedrock-trace.jsonl -out captures/bedrock-trace/run1.jsonl`.
3. **Check and pin**: `go test ./internal/trace/adapters -run TestCaptures`
   - fails if anything in `captures/` or `results/` holds an unredacted secret;
   - fails if an adapter skips or drops any record (a format mismatch);
   - compares normalised events with `internal/trace/adapters/testdata/golden/`.
     Review the events, then run with `-update` to pin them.

Use the same agent name everywhere: `scan -agent coder=…`, `proxy -client coder`,
`hook -agent coder`. Otherwise `unwired_use` and `unused_nhi` fire spuriously.

## Extending and internals

New here? Read [ARCHITECTURE.md](ARCHITECTURE.md) first: what the tool does in plain
terms, then a function-by-function walk from `main()`.

See [CONTRIBUTING.md](CONTRIBUTING.md): adding a trace adapter or scan
platform (one package and one registry line, with verified templates), and
what every goroutine does on Ctrl-C.

## Known gaps

- Adapter formats for Bedrock, Claude Code hooks, OpenAI Agents SDK and OTel
  follow the platforms' public documentation and source. Pin real captures
  under `captures/` to verify them against your environment.
- Claude Code hooks identify subagents only when the payload carries
  `agent_id`/`agent_type`; otherwise subagent calls are attributed to the main
  agent. `Task`/`Agent` tool calls still record the delegation hop.
- The Bedrock trace has no name for the root (supervisor) agent; use `-alias`.
- Correlation is by target and time. Two identical calls by different
  subagents within the window can swap attribution.

See [SCALING.md](SCALING.md) for worker pools, sharding, profiling and proxy load testing.
