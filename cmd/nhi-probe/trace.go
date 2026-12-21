package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/scan"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters"
)

func runTrace(ctx context.Context, args []string, _ io.Reader, stdout, stderr io.Writer) int {
	registry := adapters.All(detect.Default())
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var inputs listFlag
	fs.Var(&inputs, "input", "SOURCE=PATH to ingest (repeatable); sources: "+strings.Join(adapters.Names(registry), ", "))
	invPath := fs.String("inventory", "", "scan inventory JSON (from scan -out) for holdings and wiring risks")
	lineage := fs.Bool("lineage", false, "print each NHI's delegation chains as a tree")
	asJSON := fs.Bool("json", false, "print the graph as JSON")
	var aliases listFlag
	fs.Var(&aliases, "alias", "rename an agent: FROM=TO, e.g. agent/ABC123=supervisor (repeatable)")
	window := fs.Duration("correlate-window", trace.DefaultCorrelateWindow, "merge proxy calls into the same call seen by another source within this window (0 disables)")
	shared := fs.Int("shared-threshold", trace.DefaultSharedThreshold, "agents per NHI that count as shared")
	workers := fs.Int("workers", runtime.GOMAXPROCS(0), "session shards (output is identical for any value)")
	decoders := fs.Int("decode-workers", 2, "JSON decode goroutines per input")
	queue := fs.Int("queue", trace.DefaultQueue, "batches buffered between stages (backpressure bound)")
	lateness := fs.Duration("lateness", trace.DefaultLateness, "how far out of order one input may be, in event time")
	idle := fs.Duration("session-idle", trace.DefaultSessionIdle, "evict a session this long (event time) after its last event")
	prof := addProfileFlags(fs)
	verbose := fs.Bool("v", false, "debug logging")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := newLogger(stderr, *verbose)
	defer prof.start(stderr)()
	if len(inputs) == 0 {
		fmt.Fprintln(stderr, "trace: at least one -input SOURCE=PATH is required")
		return 2
	}

	type input struct {
		a    trace.Adapter
		path string
	}
	var ins []input
	for _, in := range inputs {
		name, path, ok := strings.Cut(in, "=")
		a, known := registry[name]
		if !ok || !known || path == "" {
			fmt.Fprintf(stderr, "trace: invalid -input %q: want SOURCE=PATH with SOURCE in %s\n",
				in, strings.Join(adapters.Names(registry), ", "))
			return 2
		}
		ins = append(ins, input{a, path})
	}

	var inv *scan.Inventory
	if *invPath != "" {
		data, err := os.ReadFile(*invPath)
		if err == nil {
			inv = &scan.Inventory{}
			err = json.Unmarshal(data, inv)
		}
		if err != nil {
			fmt.Fprintf(stderr, "trace: inventory %s: %v\n", *invPath, err)
			return 1
		}
	}

	aliasMap := map[string]string{}
	for _, al := range aliases {
		from, to, ok := strings.Cut(al, "=")
		if !ok || from == "" || to == "" {
			fmt.Fprintf(stderr, "trace: invalid -alias %q: want FROM=TO\n", al)
			return 2
		}
		aliasMap[from] = to
	}

	p := trace.NewPipeline(trace.Options{Inventory: inv, SharedThreshold: *shared,
		CorrelateWindow: *window, Aliases: aliasMap, Workers: *workers, Queue: *queue,
		Lateness: *lateness, SessionIdle: *idle}, len(ins))
	dctx := trace.WithDecodeWorkers(ctx, *decoders)
	errs := make([]error, len(ins))
	var wg sync.WaitGroup
	for i, in := range ins {
		wg.Add(1)
		go func() { // one reader per input; Close lets the pipeline finish even on error
			defer wg.Done()
			src := p.Source(i)
			defer src.Close()
			errs[i] = streamFile(dctx, in.a, in.path, log, src.Emit)
		}()
	}
	wg.Wait()
	g := p.Wait()
	log.Debug("pipeline", "events", g.Stats.Events, "calls", g.Stats.Calls, "late", g.Stats.Late,
		"dropped_late", g.Stats.Dropped, "peak_sessions", g.Stats.PeakSessions)
	if g.Stats.Dropped > 0 {
		log.Warn("events arrived after their call was resolved; raise -lateness", "dropped", g.Stats.Dropped)
	}

	interrupted := ctx.Err() != nil
	for _, err := range errs {
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "trace:", trace.SafeError(err))
			return 1
		}
	}
	if interrupted {
		g.Partial = true
		log.Warn("interrupted; writing partial graph", "events", g.Stats.Events)
	}

	var err error
	switch {
	case *asJSON:
		err = trace.WriteJSON(stdout, g)
	case *lineage:
		err = trace.WriteLineage(stdout, g, trace.LabelsFrom(inv))
	default:
		err = trace.WriteText(stdout, g)
	}
	if err != nil {
		fmt.Fprintln(stderr, "trace:", err)
		return 1
	}
	if interrupted {
		return exitInterrupted
	}
	return 0
}

func streamFile(ctx context.Context, a trace.Adapter, path string, log *slog.Logger, emit func(trace.Event)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		defer zr.Close()
		r = zr
	}
	if err := trace.Stream(ctx, a, r, log, emit); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
