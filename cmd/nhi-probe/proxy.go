package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/proxy"
)

func runProxy(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: nhi-probe proxy -server NAME [flags] -- COMMAND [ARGS...]   (stdio)")
		fmt.Fprintln(stderr, "       nhi-probe proxy -server NAME -listen ADDR -upstream URL [flags] (Streamable HTTP)")
		fs.PrintDefaults()
	}
	server := fs.String("server", "", "logical MCP server name, e.g. github (required)")
	client := fs.String("client", "", "client agent name (default: learned from initialize clientInfo)")
	events := fs.String("events", "", "append events as JSONL to this file (default: stderr)")
	listen := fs.String("listen", "", "HTTP mode: listen address, e.g. 127.0.0.1:8081")
	upstream := fs.String("upstream", "", "HTTP mode: upstream MCP server base URL")
	queue := fs.Int("queue", 4096, "events buffered before tool calls wait for the event writer")
	verbose := fs.Bool("v", false, "debug logging")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := newLogger(stderr, *verbose)
	if *server == "" {
		fmt.Fprintln(stderr, "proxy: -server is required")
		return 2
	}

	var sinkW io.Writer = stderr // stdout carries the MCP protocol in stdio mode
	if *events != "" {
		f, err := os.OpenFile(*events, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, "proxy:", err)
			return 1
		}
		defer f.Close()
		sinkW = f
	}
	sink := proxy.NewAsyncSink(bufio.NewWriterSize(sinkW, 64<<10), *queue,
		func(err error) { log.Error("write event", "err", err) })
	defer sink.Close() // after the relays stop: flushes every queued event
	insp := &proxy.Inspector{Detectors: detect.Default(), Sink: sink}

	if *listen != "" || *upstream != "" {
		if fs.NArg() > 0 || *listen == "" || *upstream == "" {
			fmt.Fprintln(stderr, "proxy: HTTP mode needs -listen and -upstream and no command")
			return 2
		}
		return serveHTTP(ctx, *listen, *upstream, *server, *client, insp, log)
	}

	code, err := proxy.RunStdio(ctx, proxy.StdioConfig{
		Server: *server, Client: *client, Command: fs.Args(), Env: os.Environ(),
	}, insp, stdin, stdout, stderr)
	switch {
	case errors.Is(err, context.Canceled):
		log.Info("mcp proxy stopped", "server_exit", code)
		return exitInterrupted
	case err != nil:
		log.Error("proxy failed", "err", err)
	}
	return code
}

func serveHTTP(ctx context.Context, listen, upstream, server, client string, insp *proxy.Inspector, log *slog.Logger) int {
	u, err := url.Parse(upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		log.Error("invalid -upstream; want http(s)://host[/path]", "upstream", upstream)
		return 2
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           proxy.NewHTTPProxy(u, server, client, insp, log),
		ReadHeaderTimeout: 10 * time.Second,
	}
	// On cancellation, stop accepting connections and give in-flight
	// requests shutdownGrace to finish; ListenAndServe returns as soon as
	// Shutdown starts, so wait for Shutdown itself before exiting.
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Warn("forced shutdown; in-flight requests cut", "err", err)
			srv.Close()
		}
	}()
	log.Info("mcp proxy listening", "listen", listen, "upstream", u.Redacted(), "server", server)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("proxy server failed", "err", err)
		return 1
	}
	<-stopped
	log.Info("mcp proxy stopped")
	return exitInterrupted // only cancellation stops the server
}

// shutdownGrace keeps Ctrl-C under two seconds end to end.
const shutdownGrace = 1500 * time.Millisecond
