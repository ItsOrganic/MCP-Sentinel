package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/platforms"
	"github.com/ItsOrganic/MCP-Sentinel/internal/scan"
)

func runScan(ctx context.Context, args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var agents listFlag
	fs.Var(&agents, "agent", "scan a config as a named lab agent: NAME=PLATFORM:PATH (repeatable)")
	noDiscover := fs.Bool("no-discover", false, "skip default config locations; scan only -agent targets")
	home := fs.String("home", "", "home directory for discovery (default: $HOME)")
	cwd := fs.String("cwd", "", "project directory for discovery (default: current directory)")
	out := fs.String("out", "", "also write the JSON inventory to this file (input for trace -inventory)")
	asJSON := fs.Bool("json", false, "print JSON instead of a table")
	var trees listFlag
	fs.Var(&trees, "path", "also walk this directory tree: agent configs by file name, signatures in every other text file (repeatable)")
	workers := fs.Int("workers", runtime.GOMAXPROCS(0), "file workers for -path (output is identical for any value)")
	queue := fs.Int("queue", 0, "paths and results buffered between stages (default 4 x workers)")
	maxSize := fs.Int64("max-file-size", 8<<20, "skip larger files under -path")
	prof := addProfileFlags(fs)
	verbose := fs.Bool("v", false, "debug logging")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := newLogger(stderr, *verbose)
	defer prof.start(stderr)()

	var targets []scan.Target
	for _, spec := range agents {
		t, err := parseAgentTarget(spec)
		if err != nil {
			fmt.Fprintln(stderr, "scan:", err)
			return 2
		}
		targets = append(targets, t)
	}
	if !*noDiscover {
		env, err := hostEnv(*home, *cwd)
		if err != nil {
			fmt.Fprintln(stderr, "scan:", err)
			return 1
		}
		targets = append(targets, scan.DiscoverTargets(platforms.All(), env)...)
	}

	scanner := scan.Scanner{Detectors: detect.Default(), Log: log}
	inv, scanErr := scanner.Scan(ctx, targets)
	if len(trees) > 0 && scanErr == nil {
		var tinv scan.Inventory
		var st scan.TreeStats
		tinv, st, scanErr = scanner.ScanTrees(ctx, trees, scan.TreeOptions{
			Platforms: platforms.All(), Raw: detect.Set(detect.Signatures),
			Workers: *workers, Queue: *queue, MaxFileSize: *maxSize,
		})
		inv = scan.Merge(inv, tinv)
		log.Info("tree scan", "files", st.Files, "scanned", st.Scanned, "bytes", st.Bytes,
			"skipped", st.Skipped, "configs", st.Configs, "exposures", st.Exposures,
			"elapsed", st.Elapsed.Round(time.Millisecond),
			"MB_per_s", fmt.Sprintf("%.1f", float64(st.Bytes)/1e6/st.Elapsed.Seconds()))
		if scanErr != nil && !errors.Is(scanErr, context.Canceled) {
			log.Warn("tree scan", "err", scanErr)
			scanErr = nil
		}
	}
	if scanErr != nil {
		log.Warn("scan interrupted; writing partial inventory", "err", scanErr)
	}

	if *out != "" {
		if err := writeJSONFile(*out, inv); err != nil {
			fmt.Fprintln(stderr, "scan:", err)
			return 1
		}
	}
	var err error
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(inv)
	} else {
		err = writeInventoryText(stdout, inv)
	}
	if err != nil {
		fmt.Fprintln(stderr, "scan:", err)
		return 1
	}
	if scanErr != nil {
		return exitInterrupted
	}
	return 0
}

// parseAgentTarget parses NAME=PLATFORM:PATH.
func parseAgentTarget(spec string) (scan.Target, error) {
	name, rest, ok := strings.Cut(spec, "=")
	plat, path, ok2 := strings.Cut(rest, ":")
	if !ok || !ok2 || name == "" || path == "" {
		return scan.Target{}, fmt.Errorf("invalid -agent %q: want NAME=PLATFORM:PATH", spec)
	}
	p, found := platforms.ByName(plat)
	if !found {
		var names []string
		for _, p := range platforms.All() {
			names = append(names, p.Name())
		}
		return scan.Target{}, fmt.Errorf("unknown platform %q (known: %s)", plat, strings.Join(names, ", "))
	}
	return scan.Target{Agent: name, Platform: p, Path: path}, nil
}

func hostEnv(home, cwd string) (agentcfg.Env, error) {
	var err error
	if home == "" {
		if home, err = os.UserHomeDir(); err != nil {
			return agentcfg.Env{}, fmt.Errorf("resolve home: %w", err)
		}
	}
	if cwd == "" {
		if cwd, err = os.Getwd(); err != nil {
			return agentcfg.Env{}, fmt.Errorf("resolve cwd: %w", err)
		}
	}
	return agentcfg.Env{Home: home, Cwd: cwd, GOOS: runtime.GOOS}, nil
}

func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	// The inventory holds no secrets, but it maps where secrets live: 0600.
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func writeInventoryText(w io.Writer, inv scan.Inventory) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NHI\tDETECTOR\tREDACTED\tAGENT\tSERVER\tLOCATION\tFILE")
	for _, n := range inv.NHIs {
		for _, wr := range n.Wiring {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				n.ID, n.Detector, n.Redacted, wr.Agent, wr.Server, wr.Location, wr.Path)
		}
	}
	for _, f := range inv.Files {
		if f.Error != "" {
			fmt.Fprintf(tw, "\nerror\t%s\t%s\t%s\n", f.Agent, f.Path, f.Error)
		}
	}
	fmt.Fprintf(tw, "\n%d distinct NHIs across %d config files\n", len(inv.NHIs), len(inv.Files))
	if len(inv.Exposures) > 0 {
		const show = 20
		fmt.Fprintln(tw, "\nEXPOSED AT REST\tDETECTOR\tREDACTED\tFILE:LINE")
		for i, e := range inv.Exposures {
			if i == show {
				fmt.Fprintf(tw, "... %d more (see -json or -out)\n", len(inv.Exposures)-show)
				break
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s:%d\n", e.ID, e.Detector, e.Redacted, e.Path, e.Line)
		}
	}
	return tw.Flush()
}
