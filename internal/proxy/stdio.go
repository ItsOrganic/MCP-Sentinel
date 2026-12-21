package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"syscall"
	"time"
)

// StdioConfig describes an MCP server launched as a child process.
type StdioConfig struct {
	Server  string   // logical server name, e.g. "github"
	Client  string   // optional; otherwise learned from initialize
	Command []string // server command line
	Env     []string // child environment (KEY=VALUE)
}

// StopGrace is how long the server gets to exit after SIGTERM when ctx is
// cancelled, before it is killed.
const StopGrace = time.Second

// RunStdio launches the server and relays newline-delimited JSON-RPC between
// the client (in/out) and the child unchanged. Child stderr goes to errOut.
// It returns the child's exit code.
//
// When ctx is cancelled the server is sent SIGTERM and, if still running
// after StopGrace, SIGKILL; RunStdio then returns ctx.Err().
func RunStdio(ctx context.Context, cfg StdioConfig, insp *Inspector, in io.Reader, out, errOut io.Writer) (int, error) {
	if len(cfg.Command) == 0 {
		return 1, errors.New("stdio proxy: no server command given")
	}
	cmd := exec.CommandContext(ctx, cfg.Command[0], cfg.Command[1:]...)
	cmd.Env = cfg.Env
	cmd.Stdout = out // server->client is relayed untouched
	cmd.Stderr = errOut
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = StopGrace
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return 1, fmt.Errorf("stdio proxy: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("stdio proxy: start %q: %w", cfg.Command[0], err)
	}

	shard := newShard(newSessionID("stdio"), "stdio", cfg.Server, cfg.Client,
		EnvCredentials(insp.Detectors, cfg.Env, cfg.Command[1:]))

	relayErr := make(chan error, 1)
	go func() {
		relayErr <- relayLines(in, childIn, func(line []byte) { insp.Inspect(shard, line, nil) })
		childIn.Close()
	}()

	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		// After Cancel, Wait reports ctx.Err() even for a clean exit, so the
		// server's real status comes from ProcessState.
		code := exitCode(waitErr)
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		return code, fmt.Errorf("stdio proxy: stopped: %w", ctx.Err())
	}
	select {
	case err := <-relayErr:
		if err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, syscall.EPIPE) {
			return exitCode(waitErr), fmt.Errorf("stdio proxy: relay: %w", err)
		}
	default: // child exited while the client was still connected
	}
	var ee *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &ee) {
		return 1, fmt.Errorf("stdio proxy: %w", waitErr)
	}
	return exitCode(waitErr), nil
}

// relayLines copies src to dst line by line, forwarding each line before
// observing it so inspection never delays or alters the protocol.
func relayLines(src io.Reader, dst io.Writer, observe func([]byte)) error {
	r := bufio.NewReader(src)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if _, werr := dst.Write(line); werr != nil {
				return werr
			}
			observe(line)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		return 1
	}
	return 0
}
