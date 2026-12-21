package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

// workload is the lab scenario and the correlation scenario, replayed as
// copies with rewritten sessions, split into one stream per source, each
// shuffled by up to maxDisorder in event time.
func workload(copies int, maxDisorder time.Duration, seed uint64) (map[string][]Event, []Event) {
	lab, _ := labScenario()
	base := append(lab, correlationScenario()...)
	shift := Span(base) + time.Hour
	var all []Event
	for n := 0; n < copies; n++ {
		all = append(all, Replica(base, n, shift)...)
	}
	bySource := map[string][]Event{}
	for _, e := range all {
		bySource[e.Source] = append(bySource[e.Source], e)
	}
	rng := rand.New(rand.NewPCG(seed, seed))
	for _, evs := range bySource {
		// Sort by a jittered key: events move at most maxDisorder.
		key := make(map[*Event]time.Time, len(evs))
		for i := range evs {
			key[&evs[i]] = evs[i].TS.Add(time.Duration(rng.Int64N(int64(maxDisorder) + 1)))
		}
		ptrs := make([]*Event, len(evs))
		for i := range evs {
			ptrs[i] = &evs[i]
		}
		sort.SliceStable(ptrs, func(i, j int) bool { return key[ptrs[i]].Before(key[ptrs[j]]) })
		sorted := make([]Event, len(evs))
		for i, p := range ptrs {
			sorted[i] = *p
		}
		copy(evs, sorted)
	}
	return bySource, all
}

func correlationScenario() []Event {
	sec := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	return []Event{
		{TS: sec(0), Source: "claude-hooks", Session: "s1", Span: "cc:s1", Agent: "coder", Kind: KindAgentInvoke, Target: "agent:coder"},
		{TS: sec(1), Source: "claude-hooks", Session: "s1", Span: "cc:s1:reviewer", ParentSpan: "cc:s1", Agent: "reviewer", Kind: KindAgentInvoke, Target: "agent:reviewer"},
		{TS: sec(10), Source: "claude-hooks", Session: "s1", Span: "cc:t1", ParentSpan: "cc:s1:reviewer", Agent: "reviewer", Kind: KindToolCall, Target: "mcp:github/get_pr"},
		{TS: sec(20), Source: "claude-hooks", Session: "s1", Span: "cc:t2", ParentSpan: "cc:s1:reviewer", Agent: "reviewer", Kind: KindToolCall, Target: "mcp:github/get_pr"},
		{TS: sec(10.3), Source: "mcp-proxy", Session: "p", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/get_pr", NHI: "hdr"},
		{TS: sec(20.2), Source: "mcp-proxy", Session: "p", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/get_pr", NHI: "hdr"},
		{TS: sec(40), Source: "mcp-proxy", Session: "p", Agent: "coder", Kind: KindToolCall, Target: "mcp:github/get_pr", NHI: "hdr"},
	}
}

func runStreams(t *testing.T, bySource map[string][]Event, opt Options) Graph {
	t.Helper()
	names := make([]string, 0, len(bySource))
	for n := range bySource {
		names = append(names, n)
	}
	sort.Strings(names)
	p := NewPipeline(opt, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			src := p.Source(i)
			defer src.Close()
			for _, e := range bySource[n] {
				src.Emit(e)
			}
		}()
	}
	wg.Wait()
	return p.Wait()
}

func graphJSON(t *testing.T, g Graph) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, g); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// TestOutputIdenticalForAnyWorkerCount runs the streaming pipeline with
// out-of-order concurrent sources, tiny batches and queues (constant
// backpressure) and eviction, and compares it with the in-memory build.
func TestOutputIdenticalForAnyWorkerCount(t *testing.T) {
	_, inv := labScenario()
	bySource, all := workload(40, 30*time.Second, 7)
	want := graphJSON(t, Build(all, Options{Inventory: inv, CorrelateWindow: DefaultCorrelateWindow}))
	if !strings.Contains(want, `"calls": 40`) {
		t.Fatalf("expected per-copy calls to add up:\n%s", want)
	}
	for _, workers := range []int{1, 2, 4, 8, 16} {
		for _, batch := range []int{1, 7, 512} {
			t.Run(fmt.Sprintf("workers=%d/batch=%d", workers, batch), func(t *testing.T) {
				g := runStreams(t, bySource, Options{
					Inventory: inv, CorrelateWindow: DefaultCorrelateWindow,
					Workers: workers, Batch: batch, Queue: 1,
					Lateness: time.Minute, SessionIdle: 5 * time.Minute,
				})
				if got := graphJSON(t, g); got != want {
					t.Fatalf("output differs from in-memory build\n got: %s\nwant: %s", got, want)
				}
				if g.Stats.Late != 0 || g.Stats.Dropped != 0 {
					t.Fatalf("no event should be late within the lateness bound: %+v", g.Stats)
				}
				if g.Stats.PeakSessions >= int64(len(all)) {
					t.Fatalf("sessions were not evicted: %+v", g.Stats)
				}
			})
		}
	}
}

// TestLateEventsAreCountedNotLost: an event beyond the lateness bound still
// counts, and the run reports it.
func TestLateEventsAreCountedNotLost(t *testing.T) {
	p := NewPipeline(Options{Workers: 2, Batch: 1, Lateness: time.Second, SessionIdle: time.Minute}, 1)
	src := p.Source(0)
	src.Emit(Event{TS: at(10), Source: "s", Session: "a", Span: "1", Agent: "x", Kind: KindToolCall, Target: "mcp:m/t", NHI: "n"})
	src.Emit(Event{TS: at(20), Source: "s", Session: "b", Span: "2", Agent: "x", Kind: KindToolCall, Target: "mcp:m/t", NHI: "n"})
	src.Emit(Event{TS: at(0), Source: "s", Session: "c", Span: "3", Agent: "x", Kind: KindToolCall, Target: "mcp:m/t", NHI: "n"})
	src.Close()
	g := p.Wait()
	if g.Stats.Late != 1 {
		t.Fatalf("late = %d, want 1", g.Stats.Late)
	}
	if len(g.Edges) != 1 || g.Edges[0].Calls != 3 || !g.Edges[0].FirstSeen.Equal(at(0)) {
		t.Fatalf("late event must still count: %+v", g.Edges)
	}
}

func TestPipelineWithNoSources(t *testing.T) {
	if g := NewPipeline(Options{}, 0).Wait(); len(g.Edges) != 0 {
		t.Fatalf("%+v", g)
	}
}

func TestEachJSONLineParallelKeepsOrder(t *testing.T) {
	var in strings.Builder
	for i := 0; i < 5000; i++ {
		if i%997 == 0 {
			in.WriteString("not json\n\n")
		}
		fmt.Fprintf(&in, "{\"n\":%d}\n", i)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, workers := range []int{1, 2, 8} {
		ctx := WithDecodeWorkers(context.Background(), workers)
		next := 0
		err := EachJSONLine(ctx, strings.NewReader(in.String()), log, "t", func(v struct{ N int }) {
			if v.N != next {
				t.Fatalf("workers=%d: got %d, want %d", workers, v.N, next)
			}
			next++
		})
		if err != nil || next != 5000 {
			t.Fatalf("workers=%d: err=%v next=%d", workers, err, next)
		}
	}
}

// TestEachJSONLineCancel stops mid-stream and leaves no goroutines behind
// (TestMain checks with goleak).
func TestEachJSONLineCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(WithDecodeWorkers(context.Background(), 4))
	defer cancel()
	r := infiniteLines{line: []byte("{\"n\":1}\n")}
	seen := 0
	err := EachJSONLine(ctx, &r, slog.New(slog.NewTextHandler(io.Discard, nil)), "t", func(struct{ N int }) {
		if seen++; seen == 10000 {
			cancel()
		}
	})
	if err != context.Canceled {
		t.Fatalf("err = %v", err)
	}
}

type infiniteLines struct {
	line []byte
	off  int
}

func (r *infiniteLines) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c := copy(p[n:], r.line[r.off:])
		n += c
		r.off = (r.off + c) % len(r.line)
	}
	return n, nil
}

func TestReplicaRewritesIDsAndTime(t *testing.T) {
	lab, _ := labScenario()
	r := Replica(lab, 3, time.Hour)
	for _, e := range r {
		if e.Kind == KindHolds {
			t.Fatal("only copy 0 keeps holdings")
		}
		if e.Span != "" && !strings.HasSuffix(e.Span, "~3") || e.ParentSpan != "" && !strings.HasSuffix(e.ParentSpan, "~3") {
			t.Fatalf("ids not rewritten: %+v", e)
		}
	}
	if !r[0].TS.Equal(lab[0].TS.Add(3 * time.Hour)) {
		t.Fatalf("time not shifted: %v", r[0].TS)
	}
	data, _ := json.Marshal(r)
	if bytes.Contains(data, []byte(`"session":"s-91"`)) {
		t.Fatal("session kept its original id")
	}
}

func TestMaxCopiesPreventsOverflow(t *testing.T) {
	shift := 16 * time.Hour
	n := MaxCopies(shift)
	if time.Duration(n)*shift < 0 || time.Duration(n+1)*shift > 0 {
		t.Fatalf("MaxCopies(%v) = %d is not the overflow boundary", shift, n)
	}
}

func TestReplayOrderedIsTimeOrderedAndComplete(t *testing.T) {
	lab, _ := labScenario()
	var got []Event
	ReplayOrdered(lab, 50, 30*time.Second, func(n int, e Event) bool { got = append(got, e); return true })
	want := 0
	for n := 0; n < 50; n++ {
		want += len(Replica(lab, n, 30*time.Second))
	}
	if len(got) != want {
		t.Fatalf("got %d events, want %d", len(got), want)
	}
	for i := 1; i < len(got); i++ {
		if !got[i-1].TS.IsZero() && got[i].TS.Before(got[i-1].TS) {
			t.Fatalf("event %d goes back in time", i)
		}
	}
}
