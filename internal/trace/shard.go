package trace

import (
	"container/heap"
	"strings"
	"time"
)

// shard owns a disjoint set of sessions. Only its goroutine touches its
// state, so it needs no locks.
type shard struct {
	opt    Options
	settle time.Duration
	in     chan shardMsg

	sessions map[string]*session
	pending  callHeap
	acc      accum

	wm, lastEvict time.Time
	wmOK          bool

	dropped, peak int64
}

type session struct {
	spans   map[string]*spanNode
	calls   map[string]*call // by call key; resolved calls keep an empty marker
	lastTS  time.Time
	pending int
}

type spanNode struct {
	agent  string
	parent string
	nhis   map[string]bool
}

// call is every event of one tool call or agent invocation (several when it
// carried several credentials, or when correlation merged a proxy record in).
type call struct {
	sess   *session
	key    string
	ts     time.Time
	events []Event
	done   bool
}

// callHeap orders pending calls by (ts, key), with the key inline (see
// orphanHeap).
type callHeap []callEntry

type callEntry struct {
	ts  int64 // UnixNano
	key string
	c   *call
}

func (h callHeap) Len() int { return len(h) }
func (h callHeap) Less(i, j int) bool {
	if h[i].ts != h[j].ts {
		return h[i].ts < h[j].ts
	}
	return h[i].key < h[j].key
}
func (h callHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *callHeap) Push(x any)   { *h = append(*h, x.(callEntry)) }
func (h *callHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = callEntry{}
	*h = old[:len(old)-1]
	return e
}

func newShard(opt Options) *shard {
	return &shard{
		opt: opt, in: make(chan shardMsg, opt.Queue), sessions: map[string]*session{}, acc: newAccum(),
		// A correlated proxy record is released up to one window after its
		// anchor, and may itself be one window earlier or later.
		settle: 2 * opt.CorrelateWindow,
	}
}

func (s *shard) run() {
	for m := range s.in {
		for _, e := range m.events {
			s.add(e)
		}
		if m.wmOK && (!s.wmOK || m.wm.After(s.wm)) {
			s.wm, s.wmOK = m.wm, true
			s.resolveReady()
			s.evictIdle()
		}
	}
	for s.pending.Len() > 0 {
		s.resolve(heap.Pop(&s.pending).(callEntry).c)
	}
}

func (s *shard) add(e Event) {
	sess, ok := s.sessions[e.Session]
	if !ok {
		sess = &session{spans: map[string]*spanNode{}, calls: map[string]*call{}}
		s.sessions[e.Session] = sess
		if n := int64(len(s.sessions)); n > s.peak {
			s.peak = n
		}
	}
	if e.TS.After(sess.lastTS) {
		sess.lastTS = e.TS
	}
	if e.Span != "" {
		n, ok := sess.spans[e.Span]
		if !ok {
			n = &spanNode{agent: e.Agent, parent: e.ParentSpan}
			sess.spans[e.Span] = n
		} else {
			// Same span from two sources (or a merged proxy record): keep
			// the result independent of arrival order.
			n.agent = pick(n.agent, e.Agent)
			n.parent = pick(n.parent, e.ParentSpan)
		}
		if e.NHI != "" {
			if n.nhis == nil {
				n.nhis = map[string]bool{}
			}
			n.nhis[e.NHI] = true
		}
	}
	if e.Kind != KindToolCall && e.Kind != KindAgentInvoke {
		return
	}
	key := callKey(e)
	c, ok := sess.calls[key]
	switch {
	case !ok:
		c = &call{sess: sess, key: key, ts: e.TS}
		sess.calls[key] = c
		sess.pending++
		heap.Push(&s.pending, callEntry{ts: e.TS.UnixNano(), key: key, c: c})
	case c.done:
		s.dropped++ // arrived after its call was resolved
		return
	}
	c.events = append(c.events, e)
}

// pick prefers a non-empty value, then the smaller one.
func pick(a, b string) string {
	if a == "" || (b != "" && b < a) {
		return b
	}
	return a
}

func (s *shard) resolveReady() {
	cut := s.wm.Add(-s.settle).UnixNano() // ready: ts + settle < wm
	for s.pending.Len() > 0 && s.pending[0].ts < cut {
		s.resolve(heap.Pop(&s.pending).(callEntry).c)
	}
}

// evictIdle drops sessions with nothing pending whose last event is more
// than SessionIdle behind the watermark.
func (s *shard) evictIdle() {
	if s.wm.Sub(s.lastEvict) < s.opt.SessionIdle/4 {
		return
	}
	s.lastEvict = s.wm
	cutoff := s.wm.Add(-s.opt.SessionIdle)
	for id, sess := range s.sessions {
		if sess.pending == 0 && sess.lastTS.Before(cutoff) {
			delete(s.sessions, id)
		}
	}
}

// resolve folds one call into the shard's counters: one implicit count per
// (resource, agent, path) and one direct count per NHI carried on the call.
func (s *shard) resolve(c *call) {
	type group struct {
		k      iKey
		st     stat
		direct map[string]*stat
	}
	var groups []*group
	for _, e := range c.events {
		hops := chain(c.sess, e)
		if e.Kind == KindToolCall {
			hops = append(hops, Resource(e.Target))
		}
		k := iKey{res: Resource(e.Target), agent: e.Agent, path: strings.Join(hops, PathSep)}
		var g *group
		for _, x := range groups {
			if x.k == k {
				g = x
			}
		}
		if g == nil {
			g = &group{k: k, st: stat{n: 1}, direct: map[string]*stat{}}
			groups = append(groups, g)
		}
		g.st.widen(e.TS)
		if e.NHI != "" {
			d := g.direct[e.NHI]
			if d == nil {
				d = &stat{n: 1}
				g.direct[e.NHI] = d
			}
			d.widen(e.TS)
			s.passthrough(c.sess, e)
		}
	}
	for _, g := range groups {
		s.acc.addImplicit(g.k, g.st)
		for id, d := range g.direct {
			s.acc.addDirect(dKey{nhi: id, res: g.k.res, agent: g.k.agent, path: g.k.path}, *d)
		}
	}
	s.acc.calls++
	c.done, c.events = true, nil
	c.sess.pending--
}

// chain returns the agents from the outermost delegator down to e.Agent,
// following parent spans within the session.
func chain(sess *session, e Event) []string {
	var rev []string
	seen := map[string]bool{e.Span: true}
	for p := e.ParentSpan; p != "" && !seen[p]; {
		seen[p] = true
		n, ok := sess.spans[p]
		if !ok {
			break
		}
		if n.agent != "" {
			rev = append(rev, n.agent)
		}
		p = n.parent
	}
	out := make([]string, 0, len(rev)+2)
	for i := len(rev) - 1; i >= 0; i-- {
		out = appendHop(out, rev[i])
	}
	return appendHop(out, e.Agent)
}

func appendHop(hops []string, h string) []string {
	if len(hops) > 0 && hops[len(hops)-1] == h {
		return hops
	}
	return append(hops, h)
}

// passthrough flags a credential carried directly on calls by two different
// agents in the same delegation chain.
func (s *shard) passthrough(sess *session, e Event) {
	seen := map[string]bool{e.Span: true}
	for p := e.ParentSpan; p != "" && !seen[p]; {
		seen[p] = true
		n, ok := sess.spans[p]
		if !ok {
			return
		}
		if n.agent != "" && n.agent != e.Agent && n.nhis[e.NHI] {
			s.acc.passes[[3]string{e.NHI, n.agent, e.Agent}] = true
		}
		p = n.parent
	}
}

func callKey(e Event) string {
	if e.Span != "" {
		return e.Source + "|" + e.Session + "|" + e.Span
	}
	return e.Source + "|" + e.Session + "|" + e.TS.String() + "|" + e.Agent + "|" + e.Target
}

// ---- counters ----

type stat struct {
	n           int
	first, last time.Time
}

func (s *stat) widen(ts time.Time) {
	if s.first.IsZero() || ts.Before(s.first) {
		s.first = ts
	}
	if ts.After(s.last) {
		s.last = ts
	}
}

func (s *stat) merge(o stat) {
	s.n += o.n
	if !o.first.IsZero() {
		s.widen(o.first)
	}
	if !o.last.IsZero() {
		s.widen(o.last)
	}
}

type iKey struct{ res, agent, path string }
type dKey struct{ nhi, res, agent, path string }

// accum holds commutative counters, so merging shards in any order or split
// gives the same result.
type accum struct {
	implicit map[iKey]*stat
	direct   map[dKey]*stat
	passes   map[[3]string]bool
	calls    int64
}

func newAccum() accum {
	return accum{implicit: map[iKey]*stat{}, direct: map[dKey]*stat{}, passes: map[[3]string]bool{}}
}

func (a *accum) addImplicit(k iKey, st stat) {
	if cur := a.implicit[k]; cur != nil {
		cur.merge(st)
		return
	}
	a.implicit[k] = &st
}

func (a *accum) addDirect(k dKey, st stat) {
	if cur := a.direct[k]; cur != nil {
		cur.merge(st)
		return
	}
	a.direct[k] = &st
}

func (a *accum) merge(o accum) {
	for k, st := range o.implicit {
		a.addImplicit(k, *st)
	}
	for k, st := range o.direct {
		a.addDirect(k, *st)
	}
	for k := range o.passes {
		a.passes[k] = true
	}
	a.calls += o.calls
}
