package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace/adapters/claudehooks"
)

// runHook is invoked by Claude Code for each configured hook. It must never
// disturb the agent: it prints nothing to stdout and always exits 0, reporting
// problems on stderr only.
func runHook(_ context.Context, args []string, stdin io.Reader, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "capture file to append to (required)")
	agent := fs.String("agent", "", "label for the main agent, matching scan -agent and proxy -client")
	if err := fs.Parse(args); err != nil || *out == "" {
		fmt.Fprintln(stderr, "nhi-probe hook: -out is required")
		return 0
	}
	if err := appendHook(*out, *agent, stdin); err != nil {
		fmt.Fprintln(stderr, "nhi-probe hook:", trace.SafeError(err))
	}
	return 0
}

func appendHook(path, agent string, stdin io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	werr := claudehooks.Capture(stdin, f, agent, detect.Default(), time.Now())
	return errors.Join(werr, f.Close())
}

// runRedact rewrites a JSON or JSONL capture with every detected secret
// replaced by a marker that keeps its fingerprint, so the capture can be
// committed and still resolves to the same NHIs.
func runRedact(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "-", "input capture (JSON values, one per line or concatenated); - for stdin")
	out := fs.String("out", "-", "output file; - for stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var r io.Reader = stdin
	if *in != "-" {
		f, err := os.Open(*in)
		if err != nil {
			fmt.Fprintln(stderr, "redact:", err)
			return 1
		}
		defer f.Close()
		r = f
	}
	var w io.Writer = stdout
	var outFile *os.File
	if *out != "-" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, "redact:", err)
			return 1
		}
		outFile, w = f, f
	}

	n, err := redactStream(ctx, r, w, detect.Default())
	if outFile != nil {
		err = errors.Join(err, outFile.Close())
	}
	if err != nil {
		fmt.Fprintf(stderr, "redact: after %d records: %v\n", n, trace.SafeError(err))
		return 1
	}
	return 0
}

// redactStream re-encodes each JSON value compactly on its own line. Numbers
// are kept verbatim; object keys come out sorted.
func redactStream(ctx context.Context, r io.Reader, w io.Writer, set detect.Set) (int, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	n := 0
	for {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		var v any
		if err := dec.Decode(&v); err == io.EOF {
			return n, nil
		} else if err != nil {
			return n, fmt.Errorf("decode record %d: %w", n+1, err)
		}
		if err := enc.Encode(set.RedactJSON(v)); err != nil {
			return n, fmt.Errorf("write record %d: %w", n+1, err)
		}
		n++
	}
}
