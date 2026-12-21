# SCALING

Measured 2026-11-13 on the lab machine: 12 logical CPUs, 13 GiB RAM, NVMe
SSD, Linux 6.6, Go 1.25.13. Wall time, CPU time and peak RSS come from the
`rusage` of the finished process (a 30-line wrapper around `os/exec`; there is
no `/usr/bin/time` on this machine). Profiles are in `results/profiles/`.
Open them with `go tool pprof -http=: nhi-probe <file>`.

| bar | target | result |
|---|---|---|
| scan | ≥ 5 GB of cloned public repos plus the machine, < 512 MB | **5.95 GB** in 61 s at 8 workers, peak **147 MB** (218 MB at 16 workers) |
| proxy | ≥ 1,000 concurrent real `tools/call`, report added p50/p99 | **pending**: needs the reference MCP server started (see §3) |
| trace | replay real captures to 10M events, < 512 MB | **10,000,000 events** in 17 s (~590k events/s), peak **140–205 MB** |
| Ctrl-C | stops within 2 s, valid partial output, exit 17 | trace stops **23 ms** after cancel, with valid JSON marked `partial` and exit 17 (`TestTraceCtrlC`) |
| no leaks | proven in a test | `goleak.VerifyTestMain` in `cmd/nhi-probe`, `internal/trace`, `internal/proxy`, `internal/scan` |
| race | `go test -race ./...` passes | passes |
| determinism | identical output for any worker count | identical bytes at 1/4/8/16 workers for trace (sha256 `00a20e03…`) and for scan on a static corpus (`84875c77…`). Also asserted in `TestOutputIdenticalForAnyWorkerCount` and `TestScanTrees` |

## 1. scan

### Corpus

`nhi-probe scan -no-discover -path $HOME -workers N`. The disk has 3.6 GB
free, so nothing was cloned for this run; the corpus is what is already on the
machine:

- `~/go/pkg/mod` (3.0 GB): the Go module cache, i.e. source trees of public
  GitHub repositories as fetched by `go`.
- Local git clones, including the public VictoriaMetrics repository.
- The rest of the home directory ("plus your machine").

Per run: 627k files walked, 507k scanned, **5.95 GB of text read and
scanned**. 120k files were skipped (binary, over 8 MiB, or unreadable), and
`.git` directories and symlinks are not entered. The runs found 24 agent
configs and 434–438 exposures. The count moves because the home directory
changes during the runs: Claude Code's own transcripts grow. Findings are
counted only; this output is not committed.

### Workers

| workers | wall | throughput | CPU | peak RSS |
|---:|---:|---:|---:|---:|
| 1  | 190.0 s | 31.3 MB/s | 76 %  | 46 MB |
| 4  | 63.9 s  | 93.1 MB/s | 241 % | 84 MB |
| 8  | 60.8 s  | 97.9 MB/s | 516 % | 147 MB |
| 12 | 75.9 s  | 78.5 MB/s | 701 % | 173 MB |
| 16 | 80.9 s  | 73.5 MB/s | 767 % | 218 MB |

The 12-worker run was first, with a cold page cache; the rest ran in the
order 16, 8, 4, 1. Past 4 workers the scan is **I/O-bound**: 5.95 GB does not
fit in this machine's page cache. More workers add CPU (more files are
regex-scanned at once) and memory (each holds up to one 8 MiB file) but not
throughput. Memory is bounded by `workers × max-file-size` plus the
findings, because both channels hold only `-queue` items.

### The bottleneck and the fix

**Before.** Same corpus for both runs: the module cache plus local clones,
3.54 GB, 302k files, 12 workers, warm cache.

```
tree scan bytes=3543614455 exposures=207 elapsed=2m39.4s MB_per_s=22.2
MEASURE wall=159.49s user=1768.10s sys=21.11s cpu_util=1122% peak_rss=132.2MB
```

The profile (`results/profiles/scan-before-prefilter.cpu.pprof`) put
**98.8 % of CPU in `regexp`** (`machine.add`, `machine.match`,
`machine.step`). Go's regexp engine can skip ahead to a literal prefix, but
11 of the 12 signatures begin with `\b` or `(?i)`, which disables that. Every
byte of every file went through the NFA, 12 times.

**Fix.** Each signature declares the literals every match must contain
(`detect.Regex.Keywords`; `FoldKeywords` for the case-insensitive bearer
pattern). The expression runs only on text containing one of them, so most
files cost 12 `strings.Contains` calls (SIMD `IndexByte`).
`FuzzKeywordPrefilter` checks that the prefilter never changes a result: it
ran 281k inputs with no difference.

**After.**

```
tree scan bytes=3543614455 exposures=207 elapsed=19.0s MB_per_s=186.5
MEASURE wall=19.14s user=110.06s sys=13.82s cpu_util=647% peak_rss=145.0MB
```

| | before | after | change |
|---|---:|---:|---:|
| wall | 159.5 s | 19.1 s | **8.3× faster** |
| throughput | 22.2 MB/s | 186.5 MB/s | 8.4× |
| CPU time | 1789 s | 124 s | 14.4× less |
| findings | 207 | 207 | identical (same NHI, path, line) |

**What is left.** In the 5.95 GB profile
(`results/profiles/scan-5.9GB.cpu.pprof`), regexp is still 49 % of CPU and
syscalls are 14 %. Files that pass the prefilter, for example any text
containing `sk-`, as in `task-` or `disk-`, are still scanned whole. The next
step is to run each expression only on a window around the keyword hit. On
this disk, though, I/O sets the ceiling.

## 2. trace

### Load

The real capture `captures/mcp-proxy/run1.jsonl` holds 6 tool calls made by
Claude Code through the proxy, with 2 credentials held by the server.
`nhi-probe replay` multiplies it:

```
nhi-probe replay -input mcp-proxy=captures/mcp-proxy/run1.jsonl -events 10000000 -files 16 -out DIR
wrote 10000000 events (1666667 copies of 6 calls) to 16 files
```

Each copy gets its own session, span and parent IDs (`~n` suffix) and
starts 1 s after the previous one (`-stagger`), so copies overlap like
concurrent sessions. `trace.ReplayOrdered` k-way merges the copies, so each
file is in event-time order like a live log. That makes the load
**10,000,000 tool calls, all of which take the correlation path**: proxy
records without a parent span are held until the watermark passes them.
Correctness is judged on the original capture (`results/trace.txt`); this
load is for throughput and memory only.

Command: `nhi-probe trace -input events=replay-00.jsonl.gz … (16 inputs) -workers N -json`

### Workers

| workers | wall | events/s | CPU | peak RSS | output sha256 |
|---:|---:|---:|---:|---:|---|
| 1  | 17.7 s | 564k | 541 % | 176 MB | `00a20e03bbae92ba` |
| 4  | 16.5 s | 607k | 633 % | 160 MB | `00a20e03bbae92ba` |
| 8  | 17.0 s | 587k | 638 % | 165 MB | `00a20e03bbae92ba` |
| 16 | 17.2 s | 582k | 629 % | 166 MB | `00a20e03bbae92ba` |

Every run: 0 late events, 0 dropped, about 8.5k sessions held at peak, and
**identical output bytes**. Memory is flat in the event count because shards
resolve calls behind the watermark and evict idle sessions. A run with 10×
the events holds the same window.

### Bottleneck

Throughput does not grow with `-workers`. The profile of the largest run
(`results/profiles/trace-10M-*.cpu.pprof`) shows why. The **router**, the
single goroutine that owns the watermark, holdings and correlation index, uses
17–18 s of CPU in a 17 s run: it is busy for the whole run. Session shards
and JSON decoding run in parallel and have headroom. JSON decoding is 38 % of
all CPU, spread over 32 decoder goroutines.

Before the fix, inside the router:

- 47 % was releasing held proxy records: `container/heap.Pop` 8.7 s, with
  `orphanHeap.Less` dereferencing a pointer per comparison.
- 44 % was accepting events: map operations, building `callKey` strings, the
  heap push.

**Fix.** Keep each heap entry's timestamp in the heap slice as a Unix-nano
`int64`, so sifting compares contiguous memory and entries are 16 bytes.
Key held records by a comparable struct instead of a concatenated string.
Hash sessions with an inline FNV loop instead of `[]byte(session)`. Applied
to the shard call heap too.

| router CPU, 10M events | before | after |
|---|---:|---:|
| `heap.Pop` (held records) | 8.7 s | 5.8 s |
| `router.run` total | 18.4 s | 17.0 s |
| wall, 16 workers | 18.7 s | 17.0–17.2 s |

That is about 8 %. A tried variant that put the whole struct key in the heap
entry made it worse (router 20.2 s, because every swap copied about 100
bytes), so it was reverted. Constant factors are nearly used up.

**Next step (not done):** partition correlation by target. Matching only
ever compares records for the same target, so the router can hash `target`
over N correlators, with the watermark broadcast to all of them. That turns
the serial stage into N parallel ones.

### Ctrl-C

`TestTraceCtrlC` replays 400k events, cancels mid-run, and asserts three
things: return within 2 s (measured **23 ms**), exit **17**, and stdout that
is valid JSON with `"partial": true`. On cancel, readers stop at their next
chunk. `Source.Close` flushes what was read, the router releases held records
and closes the shards, and the shards resolve what they hold. The graph
covers every event read before the interrupt. CONTRIBUTING.md §2 walks
through each goroutine.

## 3. proxy

### What is built

- **Sessions sharded without a global lock:** a 64-stripe `sessionTable`
  keyed by FNV(`Mcp-Session-Id`).
- **Bounded event queue with backpressure:** `AsyncSink`, a channel of
  `-queue` events drained by one writer that batches writes and flushes when
  the queue empties.
- **Request bodies inspected in place:** up to 8 MiB, then 413.
- `TestHTTPProxyConcurrentSessions` drives 200 sessions × 5 calls at once
  with a queue of 1, so the sink is under constant backpressure. It checks
  for exactly one event per call, no mixed clients per session, and every
  session removed on DELETE, under `-race` and goleak.

### Latency under load: pending

The run needs a real MCP server over Streamable HTTP. The script uses the
reference server `@modelcontextprotocol/server-everything@2.3.0` and its
`echo` tool. Starting it with `npx` was not run from this session. To
produce the numbers:

```
# terminal 1
PORT=3001 npx -y @modelcontextprotocol/server-everything@2.3.0 streamableHttp
# terminal 2
scripts/proxy-load.sh 1000 20     # 1000 concurrent sessions x 20 calls, direct then through the proxy
```

The script reports p50/p90/p99/max for both paths (`cmd/mcpload`), the
proxy's peak RSS (`VmHWM`), and the event count, which should equal the
number of calls. Added latency is proxy pXX minus direct pXX.

| | p50 | p99 | peak RSS |
|---|---:|---:|---:|
| direct | — | — | n/a |
| through nhi-probe proxy | — | — | — |
| added | — | — | |

## Reproduce

```
go build -o nhi-probe ./cmd/nhi-probe
nhi-probe scan -no-discover -path $HOME -workers 8 -cpuprofile scan.cpu
nhi-probe replay -input mcp-proxy=captures/mcp-proxy/run1.jsonl -events 10000000 -files 16 -out /tmp/replay
nhi-probe trace $(for f in /tmp/replay/*.gz; do printf -- '-input events=%s ' $f; done) -workers 8 -json -cpuprofile trace.cpu > /dev/null
go test -race ./...            # includes goleak, worker-count invariance and Ctrl-C tests
```
