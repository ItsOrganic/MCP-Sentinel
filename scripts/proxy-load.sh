#!/usr/bin/env bash
# Proxy latency under load (SCALING.md). Needs a real MCP server speaking
# Streamable HTTP; start the reference server in another terminal first:
#
#   PORT=3001 npx -y @modelcontextprotocol/server-everything@2.3.0 streamableHttp
#
# Then: scripts/proxy-load.sh [sessions] [calls-per-session]
# Runs the same load directly against the server and through nhi-probe proxy,
# and prints p50/p99 for both plus the proxy's peak RSS. Every session keeps
# one tools/call in flight, so -sessions 1000 means 1000 concurrent calls.
set -euo pipefail
cd "$(dirname "$0")/.."

SESSIONS=${1:-1000}
CALLS=${2:-20}
UPSTREAM=${UPSTREAM:-http://127.0.0.1:3001/mcp}
OUT=${OUT:-$(mktemp -d)}

go build -o "$OUT/nhi-probe" ./cmd/nhi-probe
go build -o "$OUT/mcpload" ./cmd/mcpload
cat > "$OUT/peakrss.sh" <<'EOF'
#!/usr/bin/env bash
# peakrss.sh PID: print VmHWM (peak resident set) of a running process.
grep VmHWM "/proc/$1/status"
EOF
chmod +x "$OUT/peakrss.sh"

echo "== warm-up (direct)"
"$OUT/mcpload" -url "$UPSTREAM" -sessions 50 -calls 5 >/dev/null

echo "== direct: $SESSIONS sessions x $CALLS calls"
"$OUT/mcpload" -url "$UPSTREAM" -sessions "$SESSIONS" -calls "$CALLS" | tee "$OUT/direct.txt"

"$OUT/nhi-probe" proxy -server everything -client mcpload -listen 127.0.0.1:8081 \
	-upstream "$UPSTREAM" -events "$OUT/events.jsonl" 2>"$OUT/proxy.log" &
PROXY=$!
trap 'kill -INT $PROXY 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8081/ && break; sleep 0.1; done

echo "== warm-up (proxy)"
"$OUT/mcpload" -url http://127.0.0.1:8081/mcp -sessions 50 -calls 5 >/dev/null

echo "== via proxy: $SESSIONS sessions x $CALLS calls"
"$OUT/mcpload" -url http://127.0.0.1:8081/mcp -sessions "$SESSIONS" -calls "$CALLS" | tee "$OUT/proxy.txt"
echo "proxy $("$OUT/peakrss.sh" $PROXY)"

kill -INT $PROXY
wait $PROXY || echo "proxy exit status $?"
trap - EXIT
echo "events: $(wc -l <"$OUT/events.jsonl") (expected $((SESSIONS * CALLS + 250)) = measured + warm-up calls)"
echo "results in $OUT"
