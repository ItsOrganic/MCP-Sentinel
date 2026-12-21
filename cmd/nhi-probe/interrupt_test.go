package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
)

// TestMain fails the package if any test leaves a goroutine running: the
// proxy relays, the trace pipeline stages and the decode workers included.
func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

// labCapture is the real proxy capture from the lab (fingerprints only).
const labCapture = "../../captures/mcp-proxy/run1.jsonl"

// TestTraceCtrlC replays the real capture into a large input, cancels the
// trace mid-run as Ctrl-C does, and checks the contract: exit 17 within two
// seconds, with a valid graph marked partial on stdout.
func TestTraceCtrlC(t *testing.T) {
	if _, err := os.Stat(labCapture); err != nil {
		t.Skip("no lab capture")
	}
	dir := t.TempDir()
	if _, stderr, code := runCLI(t, "", "replay", "-input", "mcp-proxy="+labCapture,
		"-events", "400000", "-files", "4", "-out", dir); code != 0 {
		t.Fatalf("replay: %d %s", code, stderr)
	}
	args := []string{"trace", "-json", "-workers", "4"}
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl.gz"))
	for _, f := range files {
		args = append(args, "-input", "events="+f)
	}

	// Uninterrupted run for reference.
	full, stderr, code := runCLI(t, "", args...)
	if code != 0 {
		t.Fatalf("full run: %d %s", code, stderr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	done := make(chan int)
	go func() { done <- run(ctx, args, strings.NewReader(""), &out, &errOut) }()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case code = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("trace did not stop within 2s of Ctrl-C")
	}
	t.Logf("stopped %v after cancel", time.Since(start))
	if code != exitInterrupted {
		t.Fatalf("exit %d, want %d; stderr: %s", code, exitInterrupted, errOut.String())
	}
	var g struct {
		Partial bool `json:"partial"`
		Edges   []struct {
			Calls int `json:"calls"`
		} `json:"edges"`
	}
	if err := json.Unmarshal(out.Bytes(), &g); err != nil {
		t.Fatalf("partial output is not valid JSON: %v\n%s", err, out.String())
	}
	if !g.Partial {
		t.Fatal("interrupted output must be marked partial")
	}
	if out.String() == full {
		t.Fatal("interrupted run should cover fewer events than the full run")
	}
}

func TestScanCtrlCExits17(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code := run(ctx, []string{"scan", "-no-discover", "-agent", "a=claude-code:/nonexistent"}, strings.NewReader(""), io.Discard, io.Discard)
	if code != exitInterrupted {
		t.Fatalf("exit %d", code)
	}
}
