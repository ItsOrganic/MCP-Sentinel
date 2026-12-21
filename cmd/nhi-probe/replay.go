package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters"
)

// runReplay multiplies real captures into a large trace input for load
// tests. It normalises the captures with their adapters, then writes copies
// with rewritten session, span and parent IDs, each starting -stagger after
// the previous one (trace.Replica), round-robin across -files gzipped files in the "events"
// format. Correctness is judged on the original captures; this is for
// throughput and memory only.
func runReplay(ctx context.Context, args []string, _ io.Reader, stdout, stderr io.Writer) int {
	registry := adapters.All(detect.Default())
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var inputs listFlag
	fs.Var(&inputs, "input", "SOURCE=PATH of a real capture (repeatable)")
	total := fs.Int("events", 10_000_000, "stop after writing this many events")
	files := fs.Int("files", 8, "spread copies across this many files (one trace input each)")
	out := fs.String("out", "", "output directory (required)")
	stagger := fs.Duration("stagger", time.Second, "event-time offset between consecutive copies; copies overlap like concurrent sessions")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" || len(inputs) == 0 || *files < 1 || *total < 1 {
		fmt.Fprintln(stderr, "replay: -out, -input, -files >= 1 and -events >= 1 are required")
		return 2
	}
	log := newLogger(stderr, false)

	var base []trace.Event
	for _, in := range inputs {
		name, path, ok := strings.Cut(in, "=")
		a, known := registry[name]
		if !ok || !known {
			fmt.Fprintf(stderr, "replay: invalid -input %q\n", in)
			return 2
		}
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(stderr, "replay:", err)
			return 1
		}
		evs, err := trace.Load(ctx, a, f, log)
		f.Close()
		if err != nil {
			fmt.Fprintln(stderr, "replay:", err)
			return 1
		}
		base = append(base, evs...)
	}
	perCopy := 0
	for _, e := range base {
		if e.Kind != trace.KindHolds {
			perCopy++
		}
	}
	if perCopy == 0 {
		fmt.Fprintln(stderr, "replay: captures hold no calls")
		return 1
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		fmt.Fprintln(stderr, "replay:", err)
		return 1
	}

	type sink struct {
		f  *os.File
		zw *gzip.Writer
		bw *bufio.Writer
		je *json.Encoder
	}
	sinks := make([]*sink, *files)
	for i := range sinks {
		f, err := os.OpenFile(filepath.Join(*out, fmt.Sprintf("replay-%02d.jsonl.gz", i)), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, "replay:", err)
			return 1
		}
		zw, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
		bw := bufio.NewWriterSize(zw, 1<<20)
		sinks[i] = &sink{f: f, zw: zw, bw: bw, je: json.NewEncoder(bw)}
	}

	shift := *stagger
	if need := *total/perCopy + 1; need > trace.MaxCopies(shift) {
		fmt.Fprintf(stderr, "replay: %d copies x %v overflows event time; lower -stagger\n", need, shift)
		return 2
	}
	written, copies := 0, (*total+perCopy-1)/perCopy
	var werr error
	trace.ReplayOrdered(base, copies, shift, func(n int, e trace.Event) bool {
		if written%4096 == 0 && ctx.Err() != nil {
			return false
		}
		if werr = sinks[n%len(sinks)].je.Encode(e); werr != nil {
			return false
		}
		written++
		return written < *total
	})
	if werr != nil {
		fmt.Fprintln(stderr, "replay:", werr)
		return 1
	}
	for _, s := range sinks {
		err := s.bw.Flush()
		if err == nil {
			err = s.zw.Close()
		}
		if cerr := s.f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			fmt.Fprintln(stderr, "replay:", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "wrote %d events (%d copies of %d calls) to %d files in %s\n",
		written, copies, perCopy, len(sinks), *out)
	if ctx.Err() != nil {
		return exitInterrupted
	}
	return 0
}
