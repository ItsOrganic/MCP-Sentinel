package trace

import (
	"container/heap"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Pipeline builds the consumption graph from event streams in bounded memory.
//
//	Source.Emit ──batches──▶ router ──batches by session──▶ shard 0..N-1 ──▶ Wait: merge
//	(one per input)          (1 goroutine)                  (Workers goroutines)
//
// Every arrow is a channel of Options.Queue batches; a full channel blocks
// the sender, so a slow stage slows the inputs instead of growing memory.
//
// The router tracks a watermark: the oldest event time any open source may
// still deliver (each source's newest event minus Options.Lateness). It owns
// the global state, which is small: resource holdings and the correlation
// index of recent calls. It routes every other event to the shard that owns
// its session (FNV hash), so shards share nothing and take no locks.
//
// A shard resolves a call (its delegation chain within the session) once the
// watermark has passed it, so out-of-order events that arrive within the
// lateness bound are in place first. It folds the result into per-shard
// counters and evicts idle sessions. Wait merges the shards' counters, which
// are sums, minimums, maximums and sets, so the graph is identical for any
// worker count.
type Pipeline struct {
	opt     Options
	in      chan inBatch
	shards  []*shard
	sources []*Source

	router    router
	routerEnd chan struct{}
	shardsEnd sync.WaitGroup

	events, late atomic.Int64
}

type inBatch struct {
	src    int
	events []Event
	done   bool
}

type shardMsg struct {
	events []Event
	wm     time.Time
	wmOK   bool
}

// NewPipeline starts a pipeline that reads from the given number of sources.
// Every source must be closed before Wait returns.
func NewPipeline(opt Options, sources int) *Pipeline {
	opt = opt.withDefaults()
	p := &Pipeline{opt: opt, in: make(chan inBatch, opt.Queue), routerEnd: make(chan struct{})}
	for i := 0; i < sources; i++ {
		p.sources = append(p.sources, &Source{p: p, id: i})
	}
	for i := 0; i < opt.Workers; i++ {
		s := newShard(opt)
		p.shards = append(p.shards, s)
		p.shardsEnd.Add(1)
		go func() {
			defer p.shardsEnd.Done()
			s.run()
		}()
	}
	p.router = newRouter(p, sources)
	go func() {
		defer close(p.routerEnd)
		p.router.run()
	}()
	if sources == 0 {
		p.in <- inBatch{done: true, src: -1}
	}
	return p
}

// Source returns the i-th input. A Source must be used by one goroutine.
func (p *Pipeline) Source(i int) *Source { return p.sources[i] }

// Wait blocks until every source is closed and every shard has drained, then
// merges the shards into the graph.
func (p *Pipeline) Wait() Graph {
	<-p.routerEnd
	p.shardsEnd.Wait()
	return p.merge()
}

// Source feeds one input's events into the pipeline.
type Source struct {
	p      *Pipeline
	id     int
	buf    []Event
	closed bool
}

// Emit queues an event. It blocks while the pipeline is saturated.
func (s *Source) Emit(e Event) {
	if s.buf == nil {
		s.buf = make([]Event, 0, s.p.opt.Batch)
	}
	s.buf = append(s.buf, alias(e, s.p.opt.Aliases))
	if len(s.buf) >= s.p.opt.Batch {
		s.flush()
	}
}

func (s *Source) flush() {
	if len(s.buf) == 0 {
		return
	}
	s.p.events.Add(int64(len(s.buf)))
	s.p.in <- inBatch{src: s.id, events: s.buf}
	s.buf = nil
}

// Close flushes buffered events and marks the input finished. It is safe to
// call more than once.
func (s *Source) Close() {
	if s.closed {
		return
	}
	s.closed = true
	s.flush()
	s.p.in <- inBatch{src: s.id, done: true}
}

// alias renames agents (and agent: targets) for display, e.g. a Bedrock
// "agent/ABC123" to "supervisor".
func alias(e Event, aliases map[string]string) Event {
	if len(aliases) == 0 {
		return e
	}
	if n, ok := aliases[e.Agent]; ok {
		e.Agent = n
	}
	if a, ok := strings.CutPrefix(e.Target, "agent:"); ok {
		if n, ok := aliases[a]; ok {
			e.Target = "agent:" + n
		}
	}
	return e
}

// ---- router ----

type router struct {
	p      *Pipeline
	window time.Duration

	maxTS []time.Time
	seen  []bool
	done  []bool
	open  int

	wm, lastGC time.Time
	wmOK       bool
	// published is the watermark shards may act on. It trails wm while
	// releaseOrphans routes the records that wm made ready, so no shard
	// resolves a call before its merged proxy records reach it.
	published   time.Time
	publishedOK bool
	sentWM      []time.Time

	holdings map[string]map[string]bool // resource -> NHI IDs

	// correlation: recent calls with a span tree (anchors) and calls
	// without one (orphans) waiting for the watermark to pass their window.
	anchors    map[string][]anchorRec // target -> anchors
	anchorKeys map[string]bool
	orphans    map[orphanKey]*orphanGroup
	ready      orphanHeap
	used       map[string]bool

	out [][]Event
}

type anchorRec struct {
	ts  time.Time
	key string
	ev  Event
}

type orphanGroup struct {
	key    orphanKey
	ts     time.Time
	events []Event
}

// orphanKey identifies one call the way callKey does, as a comparable struct:
// no string building or time formatting per event.
type orphanKey struct {
	source, session, span string
	ts                    int64
	agent, target         string
}

func keyOf(e Event) orphanKey {
	if e.Span != "" {
		return orphanKey{source: e.Source, session: e.Session, span: e.Span}
	}
	return orphanKey{source: e.Source, session: e.Session, ts: e.TS.UnixNano(), agent: e.Agent, target: e.Target}
}

func (a orphanKey) less(b orphanKey) bool {
	switch {
	case a.source != b.source:
		return a.source < b.source
	case a.session != b.session:
		return a.session < b.session
	case a.span != b.span:
		return a.span < b.span
	case a.ts != b.ts:
		return a.ts < b.ts
	case a.agent != b.agent:
		return a.agent < b.agent
	}
	return a.target < b.target
}

// orphanHeap orders held groups by (ts, key). The timestamp lives in the
// slice, not behind the pointer, so sifting compares contiguous memory and
// entries stay 16 bytes; the profile showed pointer-chasing comparisons
// dominating the router.
type orphanHeap []orphanEntry

type orphanEntry struct {
	ts int64 // UnixNano; ties (rare) compare g.key
	g  *orphanGroup
}

func (h orphanHeap) Len() int { return len(h) }
func (h orphanHeap) Less(i, j int) bool {
	if h[i].ts != h[j].ts {
		return h[i].ts < h[j].ts
	}
	return h[i].g.key.less(h[j].g.key)
}
func (h orphanHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *orphanHeap) Push(x any)   { *h = append(*h, x.(orphanEntry)) }
func (h *orphanHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = orphanEntry{}
	*h = old[:len(old)-1]
	return e
}

func newRouter(p *Pipeline, sources int) router {
	return router{
		p: p, window: p.opt.CorrelateWindow,
		maxTS: make([]time.Time, sources), seen: make([]bool, sources), done: make([]bool, sources),
		open: sources, sentWM: make([]time.Time, len(p.shards)),
		holdings: map[string]map[string]bool{}, anchors: map[string][]anchorRec{},
		anchorKeys: map[string]bool{}, orphans: map[orphanKey]*orphanGroup{}, used: map[string]bool{},
		out: make([][]Event, len(p.shards)),
	}
}

func (r *router) run() {
	for b := range r.p.in {
		if b.done {
			if b.src >= 0 && !r.done[b.src] {
				r.done[b.src] = true
				r.open--
			}
			if r.open <= 0 {
				r.finish()
				return
			}
		}
		for _, e := range b.events {
			r.accept(b.src, e)
		}
		r.advance()
	}
}

func (r *router) accept(src int, e Event) {
	if !e.TS.IsZero() {
		if r.wmOK && e.TS.Before(r.wm) {
			r.p.late.Add(1)
		}
		if !r.seen[src] || e.TS.After(r.maxTS[src]) {
			r.maxTS[src] = e.TS
		}
		r.seen[src] = true
	}
	if e.Kind == KindHolds {
		if r.holdings[Resource(e.Target)] == nil {
			r.holdings[Resource(e.Target)] = map[string]bool{}
		}
		r.holdings[Resource(e.Target)][e.NHI] = true
		return
	}
	if e.Kind == KindToolCall && r.window > 0 {
		if e.ParentSpan == "" {
			key := keyOf(e)
			g, ok := r.orphans[key]
			if !ok {
				g = &orphanGroup{key: key, ts: e.TS}
				r.orphans[key] = g
				heap.Push(&r.ready, orphanEntry{ts: e.TS.UnixNano(), g: g})
			}
			g.events = append(g.events, e)
			return
		}
		key := callKey(e)
		if ak := e.Target + "\x00" + key; !r.anchorKeys[ak] {
			r.anchorKeys[ak] = true
			r.anchors[e.Target] = append(r.anchors[e.Target], anchorRec{ts: e.TS, key: key, ev: e})
		}
	}
	r.route(e)
}

// watermark is the oldest event time an open source may still deliver.
func (r *router) watermark() (time.Time, bool) {
	if r.p.opt.Lateness < 0 {
		return time.Time{}, false
	}
	var wm time.Time
	ok := false
	for i := range r.maxTS {
		if r.done[i] {
			continue
		}
		if !r.seen[i] {
			return time.Time{}, false
		}
		if !ok || r.maxTS[i].Before(wm) {
			wm, ok = r.maxTS[i], true
		}
	}
	if !ok {
		return time.Time{}, false
	}
	return wm.Add(-r.p.opt.Lateness), true
}

func (r *router) advance() {
	if wm, ok := r.watermark(); ok && (!r.wmOK || wm.After(r.wm)) {
		r.wm, r.wmOK = wm, true
		r.releaseOrphans(false)
		r.gcAnchors()
		r.published, r.publishedOK = r.wm, true
	}
	r.flush(false)
}

// releaseOrphans matches every orphan group whose window the watermark has
// passed (all of them when final), oldest first, as a batch run over the
// whole input would.
func (r *router) releaseOrphans(final bool) {
	cut := r.wm.Add(-r.window).UnixNano() // ready: ts + window < wm
	for r.ready.Len() > 0 {
		g := r.ready[0].g
		if !final && !(r.wmOK && r.ready[0].ts < cut) {
			return
		}
		heap.Pop(&r.ready)
		delete(r.orphans, g.key)
		r.match(g)
		for _, e := range g.events {
			r.route(e)
		}
	}
}

// match merges an orphan group into the nearest unused anchor for the same
// target from another source, within the window. Ties go to the smaller key.
func (r *router) match(g *orphanGroup) {
	first := g.events[0]
	best, bestDelta := -1, r.window+1
	cands := r.anchors[first.Target]
	for i, a := range cands {
		if a.ev.Source == first.Source || r.used[a.key] {
			continue
		}
		d := a.ts.Sub(first.TS).Abs()
		if d < bestDelta || d == bestDelta && best >= 0 && a.key < cands[best].key {
			best, bestDelta = i, d
		}
	}
	if best < 0 || bestDelta > r.window {
		return
	}
	a := cands[best].ev
	r.used[cands[best].key] = true
	for i := range g.events {
		e := &g.events[i]
		e.Source, e.Session, e.Span, e.ParentSpan, e.Agent = a.Source, a.Session, a.Span, a.ParentSpan, a.Agent
	}
}

// gcAnchors drops anchors no pending or future orphan can reach: pending
// orphans are newer than wm-window and match at most window away.
func (r *router) gcAnchors() {
	if r.window <= 0 || r.wm.Sub(r.lastGC) < r.window {
		return
	}
	r.lastGC = r.wm
	cutoff := r.wm.Add(-2 * r.window)
	for t, list := range r.anchors {
		kept := list[:0]
		for _, a := range list {
			if a.ts.Before(cutoff) {
				delete(r.anchorKeys, t+"\x00"+a.key)
				delete(r.used, a.key)
				continue
			}
			kept = append(kept, a)
		}
		if len(kept) == 0 {
			delete(r.anchors, t)
		} else {
			r.anchors[t] = kept
		}
	}
}

func (r *router) route(e Event) {
	i := shardOf(e.Session, len(r.out))
	r.out[i] = append(r.out[i], e)
	if len(r.out[i]) >= r.p.opt.Batch {
		r.send(i)
	}
}

// shardOf is FNV-1a over the session, inlined so it does not allocate.
func shardOf(session string, n int) int {
	h := uint32(2166136261)
	for i := 0; i < len(session); i++ {
		h ^= uint32(session[i])
		h *= 16777619
	}
	return int(h % uint32(n))
}

func (r *router) send(i int) {
	r.p.shards[i].in <- shardMsg{events: r.out[i], wm: r.published, wmOK: r.publishedOK}
	r.out[i] = nil
	r.sentWM[i] = r.published
}

// flush sends buffered events, and the watermark to shards that have not
// seen it yet.
func (r *router) flush(final bool) {
	for i := range r.out {
		if len(r.out[i]) > 0 || (r.publishedOK && r.published.After(r.sentWM[i])) || final {
			r.send(i)
		}
	}
}

func (r *router) finish() {
	r.releaseOrphans(true)
	r.flush(true)
	for _, s := range r.p.shards {
		close(s.in)
	}
}

// ---- merge ----

func (p *Pipeline) merge() Graph {
	holdings := p.router.holdings
	if inv := p.opt.Inventory; inv != nil {
		for res, ids := range inv.Holdings() {
			if holdings[res] == nil {
				holdings[res] = map[string]bool{}
			}
			for _, id := range ids {
				holdings[res][id] = true
			}
		}
	}

	acc := newAccum()
	stats := Stats{Events: p.events.Load(), Late: p.late.Load()}
	for _, s := range p.shards {
		acc.merge(s.acc)
		stats.Dropped += s.dropped
		stats.Calls += s.acc.calls
		stats.PeakSessions += s.peak
	}

	edges := map[[3]string]*Edge{}
	edge := func(id, agent, path string) *Edge {
		k := [3]string{id, agent, path}
		e, ok := edges[k]
		if !ok {
			e = &Edge{NHI: id, Agent: agent, Path: path}
			edges[k] = e
		}
		return e
	}
	for k, st := range acc.direct {
		e := edge(k.nhi, k.agent, k.path)
		e.add(UseDirect, st.n, st)
	}
	// A call reaching resource R is an implicit use of everything R holds.
	// Calls that also carried the NHI directly are counted once.
	for k, st := range acc.implicit {
		for id := range holdings[k.res] {
			both := acc.direct[dKey{nhi: id, res: k.res, agent: k.agent, path: k.path}]
			n := st.n
			if both != nil {
				n -= both.n
			}
			edge(id, k.agent, k.path).add(UseImplicit, n, st)
		}
	}

	out := make([]Edge, 0, len(edges))
	for _, e := range edges {
		sort.Strings(e.Uses)
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NHI != out[j].NHI {
			return out[i].NHI < out[j].NHI
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Agent < out[j].Agent
	})

	var pass []Risk
	for k := range acc.passes {
		pass = append(pass, Risk{Kind: RiskPassthrough, NHI: k[0], Agents: []string{k[1], k[2]},
			Detail: fmt.Sprintf("credential passed from %s to %s", k[1], k[2])})
	}
	return Graph{Edges: out, Risks: finishRisks(p.opt, out, pass), Stats: stats}
}

func (e *Edge) add(use string, calls int, st *stat) {
	e.Calls += calls
	if !containsStr(e.Uses, use) {
		e.Uses = append(e.Uses, use)
	}
	e.widen(st)
}

func (e *Edge) widen(st *stat) {
	if e.FirstSeen.IsZero() || st.first.Before(e.FirstSeen) {
		e.FirstSeen = st.first
	}
	if st.last.After(e.LastSeen) {
		e.LastSeen = st.last
	}
}
