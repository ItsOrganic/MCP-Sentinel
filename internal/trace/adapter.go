package trace

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
)

// Adapter normalises one signal source into Events.
type Adapter interface {
	// Name is the source name used on the command line and in Event.Source.
	Name() string
	// Parse reads a source export and passes each normalised event to emit,
	// in input order where the format allows (stateful formats may buffer a
	// trace or a file). Malformed records are logged and skipped; an error is
	// returned only when the input as a whole is unusable. Parse must stop and
	// return ctx.Err() once ctx is cancelled.
	Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(Event)) error
}

// maxLine bounds a single JSON line (large Bedrock traces include prompts).
const maxLine = 16 << 20

type decodeWorkersKey struct{}

// WithDecodeWorkers sets how many goroutines EachJSONLine uses to decode the
// lines of one input. Records still reach the adapter in input order.
func WithDecodeWorkers(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, decodeWorkersKey{}, n)
}

func decodeWorkers(ctx context.Context) int {
	n, _ := ctx.Value(decodeWorkersKey{}).(int)
	return max(n, 1)
}

// chunkLines is how many lines one decode job holds.
const chunkLines = 256

// EachJSONLine decodes each non-empty line of r into a fresh T and passes it to
// fn, in input order. Undecodable lines are logged with their line number and
// skipped. It returns ctx.Err() as soon as ctx is cancelled.
//
// With WithDecodeWorkers(ctx, n>1), a reader goroutine cuts the input into
// chunks, n workers decode chunks concurrently, and the caller's goroutine
// consumes them in the order they were read. Both channels hold at most 2n
// chunks, so a slow adapter stops the reader (backpressure). All goroutines
// have exited when EachJSONLine returns.
func EachJSONLine[T any](ctx context.Context, r io.Reader, log *slog.Logger, source string, fn func(T)) error {
	workers := decodeWorkers(ctx)
	if workers == 1 {
		return eachJSONLineSeq(ctx, r, log, source, fn)
	}

	type chunk struct {
		first  int // line number of lines[0]
		lines  [][]byte
		vals   []T
		errs   []error
		decode chan struct{} // closed when vals/errs are filled
	}
	jobs := make(chan *chunk, 2*workers)
	order := make(chan *chunk, 2*workers)
	var readErr error
	var wg sync.WaitGroup

	wg.Add(1)
	go func() { // reader
		defer wg.Done()
		defer close(jobs)
		defer close(order)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64<<10), maxLine)
		n := 0
		c := &chunk{first: 1, decode: make(chan struct{})}
		send := func() bool {
			select {
			case order <- c:
			case <-ctx.Done():
				return false
			}
			select {
			case jobs <- c:
			case <-ctx.Done():
				return false
			}
			return true
		}
		for sc.Scan() {
			n++
			c.lines = append(c.lines, bytes.Clone(sc.Bytes()))
			if len(c.lines) == chunkLines {
				if !send() {
					return
				}
				c = &chunk{first: n + 1, decode: make(chan struct{})}
			}
		}
		if err := sc.Err(); err != nil {
			readErr = fmt.Errorf("%s: read line %d: %w", source, n+1, err)
		}
		if len(c.lines) > 0 {
			send()
		}
	}()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() { // decoder
			defer wg.Done()
			for c := range jobs {
				c.vals = make([]T, len(c.lines))
				c.errs = make([]error, len(c.lines))
				for i, line := range c.lines {
					if len(line) > 0 {
						c.errs[i] = json.Unmarshal(line, &c.vals[i])
					}
				}
				close(c.decode)
			}
		}()
	}

	var err error
	for c := range order {
		if err = ctx.Err(); err != nil {
			break
		}
		select {
		case <-c.decode:
		case <-ctx.Done():
		}
		if err = ctx.Err(); err != nil {
			break
		}
		for i, line := range c.lines {
			if len(line) == 0 {
				continue
			}
			if c.errs[i] != nil {
				log.Warn("skipping malformed record", "source", source, "line", c.first+i, "err", SafeError(c.errs[i]))
				continue
			}
			fn(c.vals[i])
		}
	}
	if err != nil {
		// Unblock the reader and the decoders, then wait for them.
		go func() {
			for range order {
			}
		}()
		for range jobs {
		}
	}
	wg.Wait()
	if err != nil {
		return err
	}
	return readErr
}

func eachJSONLineSeq[T any](ctx context.Context, r io.Reader, log *slog.Logger, source string, fn func(T)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	n := 0
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		n++
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var v T
		if err := json.Unmarshal(line, &v); err != nil {
			log.Warn("skipping malformed record", "source", source, "line", n, "err", SafeError(err))
			continue
		}
		fn(v)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: read line %d: %w", source, n+1, err)
	}
	return nil
}

// Stream runs an adapter and passes each valid event to emit, logging and
// dropping events that fail validation.
func Stream(ctx context.Context, a Adapter, r io.Reader, log *slog.Logger, emit func(Event)) error {
	err := a.Parse(ctx, r, log, func(e Event) {
		if err := e.Validate(); err != nil {
			log.Warn("dropping invalid event", "source", a.Name(), "span", e.Span, "err", SafeError(err))
			return
		}
		emit(e)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", a.Name(), err)
	}
	return nil
}

// Load runs an adapter and collects its valid events.
func Load(ctx context.Context, a Adapter, r io.Reader, log *slog.Logger) ([]Event, error) {
	var out []Event
	if err := Stream(ctx, a, r, log, func(e Event) { out = append(out, e) }); err != nil {
		return nil, err
	}
	return out, nil
}
