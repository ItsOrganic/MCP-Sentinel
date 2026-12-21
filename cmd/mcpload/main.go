// Command mcpload drives a real MCP server over Streamable HTTP with many
// concurrent sessions and reports tools/call latency percentiles. Run it once
// against the server and once against `nhi-probe proxy` in front of it; the
// difference is the latency the proxy adds (see SCALING.md).
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:3001/mcp", "MCP endpoint")
	sessions := flag.Int("sessions", 1000, "concurrent client sessions (one in-flight call each)")
	calls := flag.Int("calls", 20, "tools/call requests per session")
	tool := flag.String("tool", "echo", "tool to call")
	args := flag.String("args", `{"message":"nhi-probe load test"}`, "tool arguments (JSON)")
	auth := flag.String("auth-env", "", "send Authorization: Bearer $VAR on every request (exercises header inspection)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	header.Set("Accept", "application/json, text/event-stream")
	if *auth != "" {
		header.Set("Authorization", "Bearer "+os.Getenv(*auth))
	}
	client := &http.Client{Transport: &http.Transport{
		MaxIdleConns: *sessions * 2, MaxIdleConnsPerHost: *sessions * 2, IdleConnTimeout: time.Minute,
	}, Timeout: 60 * time.Second}

	// Open every session first so the measured phase has all of them
	// calling at once.
	sids := make([]string, *sessions)
	var wg sync.WaitGroup
	var openErr atomic.Int64
	sem := make(chan struct{}, 200)
	for i := range sids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sid, err := initialize(ctx, client, *url, header, i)
			if err != nil {
				if openErr.Add(1) == 1 {
					fmt.Fprintln(os.Stderr, "initialize:", err)
				}
				return
			}
			sids[i] = sid
		}()
	}
	wg.Wait()

	var (
		mu    sync.Mutex
		lat   []time.Duration
		fails atomic.Int64
		first atomic.Value
	)
	start := make(chan struct{})
	t0 := time.Now()
	for i, sid := range sids {
		if sid == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]time.Duration, 0, *calls)
			<-start
			for c := 0; c < *calls && ctx.Err() == nil; c++ {
				body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, c+2, *tool, *args)
				t := time.Now()
				if err := post(ctx, client, *url, header, sid, body, true); err != nil {
					fails.Add(1)
					first.CompareAndSwap(nil, err.Error())
					continue
				}
				local = append(local, time.Since(t))
			}
			mu.Lock()
			lat = append(lat, local...)
			mu.Unlock()
			_ = i
		}()
	}
	t0 = time.Now()
	close(start)
	wg.Wait()
	elapsed := time.Since(t0)

	slices.Sort(lat)
	pct := func(p float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[min(len(lat)-1, int(p*float64(len(lat))))]
	}
	fmt.Printf("sessions=%d open_failed=%d calls_ok=%d calls_failed=%d elapsed=%.2fs rps=%.0f p50=%v p90=%v p99=%v max=%v\n",
		*sessions, openErr.Load(), len(lat), fails.Load(), elapsed.Seconds(), float64(len(lat))/elapsed.Seconds(),
		pct(0.50).Round(time.Microsecond), pct(0.90).Round(time.Microsecond), pct(0.99).Round(time.Microsecond),
		pct(1).Round(time.Microsecond))
	if v := first.Load(); v != nil {
		fmt.Fprintln(os.Stderr, "first failure:", v)
	}
}

func initialize(ctx context.Context, c *http.Client, url string, h http.Header, i int) (string, error) {
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcpload-%d","version":"1"}}}`, i)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	req.Header = h.Clone()
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if err := readResult(resp); err != nil {
		return "", err
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		return "", errors.New("no Mcp-Session-Id")
	}
	return sid, post(ctx, c, url, h, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, false)
}

func post(ctx context.Context, c *http.Client, url string, h http.Header, sid, body string, wantResult bool) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	req.Header = h.Clone()
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if !wantResult {
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode >= 300 {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
	return readResult(resp)
}

// readResult reads a JSON or SSE response until the JSON-RPC response.
func readResult(resp *http.Response) error {
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(b))
	}
	check := func(data []byte) (bool, error) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &m) != nil || m.ID == nil {
			return false, nil
		}
		if m.Error != nil {
			return true, errors.New(m.Error.Message)
		}
		return true, nil
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			if data, ok := strings.CutPrefix(sc.Text(), "data:"); ok {
				if done, err := check([]byte(strings.TrimSpace(data))); done {
					io.Copy(io.Discard, resp.Body)
					return err
				}
			}
		}
		return errors.New("stream ended without a response")
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if done, err := check(b); done {
		return err
	}
	return errors.New("no JSON-RPC response")
}
