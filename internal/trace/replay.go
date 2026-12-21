package trace

import (
	"container/heap"
	"math"
	"slices"
	"strconv"
	"time"
)

// Replica returns copy n of a recorded run for load testing: session, span
// and parent IDs get an "~n" suffix so copies never share a call or a chain,
// and timestamps move forward by n*shift. A shift shorter than the run makes
// copies overlap in event time, like concurrent sessions. The caller keeps
// n*shift within time.Duration (about 292 years); MaxCopies says how far. Holdings are facts about resources, not
// calls, so only copy 0 keeps them. Correlated proxy records keep matching
// their own copy's agent-side record because both shift together.
func Replica(events []Event, n int, shift time.Duration) []Event {
	out := make([]Event, 0, len(events))
	for _, e := range events {
		if e.Kind == KindHolds {
			if n == 0 {
				out = append(out, e)
			}
			continue
		}
		out = append(out, replicaEvent(e, n, shift))
	}
	return out
}

func replicaEvent(e Event, n int, shift time.Duration) Event {
	if n == 0 {
		return e
	}
	suffix := "~" + strconv.Itoa(n)
	e.Session = rename(e.Session, suffix)
	e.Span = rename(e.Span, suffix)
	e.ParentSpan = rename(e.ParentSpan, suffix)
	if !e.TS.IsZero() {
		e.TS = e.TS.Add(time.Duration(n) * shift)
	}
	return e
}

// ReplayOrdered emits copies 0..copies-1 of events (as Replica makes them)
// merged into one stream in event-time order, the way a live system would log
// overlapping sessions. Holdings come first. Only the copies in flight are
// held (a heap of one cursor per copy), so memory is bounded by
// run length / shift, not by copies. emit returns false to stop.
func ReplayOrdered(events []Event, copies int, shift time.Duration, emit func(n int, e Event) bool) {
	var base []Event
	for _, e := range events {
		if e.Kind == KindHolds {
			if !emit(0, e) {
				return
			}
			continue
		}
		base = append(base, e)
	}
	if len(base) == 0 {
		return
	}
	slices.SortStableFunc(base, func(a, b Event) int { return a.TS.Compare(b.TS) })
	h := &cursorHeap{}
	next := 0 // next copy to start
	for h.Len() > 0 || next < copies {
		if next < copies && (h.Len() == 0 || !(*h)[0].ts.Before(base[0].TS.Add(time.Duration(next)*shift))) {
			heap.Push(h, cursor{n: next, ts: base[0].TS.Add(time.Duration(next) * shift)})
			next++
			continue
		}
		c := heap.Pop(h).(cursor)
		if !emit(c.n, replicaEvent(base[c.i], c.n, shift)) {
			return
		}
		if c.i+1 < len(base) {
			heap.Push(h, cursor{n: c.n, i: c.i + 1, ts: base[c.i+1].TS.Add(time.Duration(c.n) * shift)})
		}
	}
}

type cursor struct {
	n, i int
	ts   time.Time
}

type cursorHeap []cursor

func (h cursorHeap) Len() int { return len(h) }
func (h cursorHeap) Less(i, j int) bool {
	if c := h[i].ts.Compare(h[j].ts); c != 0 {
		return c < 0
	}
	if h[i].n != h[j].n {
		return h[i].n < h[j].n
	}
	return h[i].i < h[j].i
}
func (h cursorHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *cursorHeap) Push(x any)   { *h = append(*h, x.(cursor)) }
func (h *cursorHeap) Pop() any {
	old := *h
	c := old[len(old)-1]
	*h = old[:len(old)-1]
	return c
}

// MaxCopies is the largest n for which n*shift fits in a time.Duration.
func MaxCopies(shift time.Duration) int {
	if shift <= 0 {
		return math.MaxInt
	}
	return int(math.MaxInt64 / int64(shift))
}

func rename(id, suffix string) string {
	if id == "" {
		return ""
	}
	return id + suffix
}

// Span returns the time from the earliest to the latest timestamp in events.
func Span(events []Event) time.Duration {
	var lo, hi time.Time
	for _, e := range events {
		if e.TS.IsZero() {
			continue
		}
		if lo.IsZero() || e.TS.Before(lo) {
			lo = e.TS
		}
		if e.TS.After(hi) {
			hi = e.TS
		}
	}
	return hi.Sub(lo)
}
