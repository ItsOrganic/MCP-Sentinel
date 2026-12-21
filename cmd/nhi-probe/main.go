// Command nhi-probe inventories, observes and traces the non-human
// identities (NHIs) consumed by AI agents and their MCP servers.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const usage = `usage: nhi-probe <command> [flags]

commands:
  scan    inventory credentials wired into agent configs
  proxy   run a transparent MCP proxy that emits one event per tools/call
  trace   build the NHI consumption graph from proxy, cloud and local signals
  hook    capture a Claude Code hook payload (run by Claude Code, see README)
  redact  replace secrets in a JSON/JSONL capture with fingerprint markers
  replay  multiply real captures into a large trace input (load tests)

Run "nhi-probe <command> -h" for command flags.
`

// exitInterrupted is the status after Ctrl-C (or SIGTERM), once partial
// output has been written.
const exitInterrupted = 17

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first Ctrl-C, restore default signal handling so a second
	// Ctrl-C terminates immediately instead of being swallowed.
	go func() {
		<-ctx.Done()
		stop()
	}()
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmds := map[string]func(context.Context, []string, io.Reader, io.Writer, io.Writer) int{
		"scan":   runScan,
		"proxy":  runProxy,
		"trace":  runTrace,
		"hook":   runHook,
		"redact": runRedact,
		"replay": runReplay,
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	return cmd(ctx, args[1:], stdin, stdout, stderr)
}

func newLogger(w io.Writer, verbose bool) *slog.Logger {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}

// listFlag collects a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }
