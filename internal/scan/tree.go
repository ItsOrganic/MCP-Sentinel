package scan

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

// Exposure is a credential found at rest in an ordinary file.
type Exposure struct {
	nhi.Fingerprint
	Detector string `json:"detector"`
	Redacted string `json:"redacted"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
}

// TreeOptions configure a tree scan.
type TreeOptions struct {
	// Platforms recognise agent configs by file name (see ConfigPlatform).
	Platforms []agentcfg.Platform
	// Raw finds credentials in every other text file. High-confidence
	// signatures only: key=value heuristics are too noisy across repos.
	Raw detect.Set
	// Workers read and scan files (default GOMAXPROCS).
	Workers int
	// Queue bounds the paths waiting for a worker and the results waiting
	// for the collector.
	Queue int
	// MaxFileSize skips larger files (default 8 MiB).
	MaxFileSize int64
}

// TreeStats describe a tree scan.
type TreeStats struct {
	Files     int64 // regular files seen
	Scanned   int64 // files read and scanned
	Bytes     int64 // bytes scanned
	Skipped   int64 // too large, binary or unreadable
	Configs   int64 // agent configs parsed
	Exposures int64
	Elapsed   time.Duration
}

// ConfigPlatform names the platform whose config lives at path, by file name.
func ConfigPlatform(path string, ps []agentcfg.Platform) (agentcfg.Platform, bool) {
	base, parent := filepath.Base(path), filepath.Base(filepath.Dir(path))
	var name string
	switch {
	case base == ".mcp.json" || base == ".claude.json":
		name = "claude-code"
	case base == "claude_desktop_config.json":
		name = "claude-desktop"
	case base == "mcp.json" && parent == ".cursor":
		name = "cursor"
	case base == "mcp.json" && parent == ".vscode":
		name = "vscode"
	default:
		return nil, false
	}
	for _, p := range ps {
		if p.Name() == name {
			return p, true
		}
	}
	return nil, false
}

type fileResult struct {
	config    *FileResult
	found     []found
	exposures []Exposure
	bytes     int64
	skipped   bool
}

// ScanTrees walks roots and scans every regular file:
//
//	walker ──paths──▶ Workers × (read, parse or detect) ──results──▶ collector
//
// Both channels hold opt.Queue items, so a slow stage throttles the one
// before it and memory stays at about Workers × MaxFileSize. The collector
// is the only goroutine that touches the inventory. .git directories and
// symlinks are skipped. On cancellation the walk stops, workers finish their
// current file, and the partial inventory is returned with ctx.Err().
func (s Scanner) ScanTrees(ctx context.Context, roots []string, opt TreeOptions) (Inventory, TreeStats, error) {
	if opt.Workers <= 0 {
		opt.Workers = runtime.GOMAXPROCS(0)
	}
	if opt.Queue <= 0 {
		opt.Queue = 4 * opt.Workers
	}
	if opt.MaxFileSize <= 0 {
		opt.MaxFileSize = 8 << 20
	}
	now := s.Now
	if now == nil {
		now = time.Now
	}
	start := time.Now()

	paths := make(chan string, opt.Queue)
	results := make(chan fileResult, opt.Queue)
	var files atomic.Int64

	var walkErr error
	go func() { // walker
		defer close(paths)
		for _, root := range roots {
			err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					return nil // unreadable entry: skip it, keep walking
				}
				if d.IsDir() {
					if d.Name() == ".git" {
						return filepath.SkipDir
					}
					return nil
				}
				if !d.Type().IsRegular() {
					return nil
				}
				files.Add(1)
				select {
				case paths <- path:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			if err != nil && !errors.Is(err, context.Canceled) {
				walkErr = err
			}
			if ctx.Err() != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < opt.Workers; i++ {
		wg.Add(1)
		go func() { // worker
			defer wg.Done()
			for path := range paths {
				if ctx.Err() != nil {
					continue // drain so the walker can exit
				}
				results <- s.scanFile(path, opt)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	inv := Inventory{GeneratedAt: now().UTC()}
	stats := TreeStats{}
	byHash := map[string]*NHI{}
	for r := range results { // collector
		if r.skipped {
			stats.Skipped++
			continue
		}
		stats.Scanned++
		stats.Bytes += r.bytes
		if r.config != nil {
			stats.Configs++
			inv.Files = append(inv.Files, *r.config)
			for _, f := range r.found {
				add(byHash, f)
			}
		}
		inv.Exposures = append(inv.Exposures, r.exposures...)
	}
	inv.NHIs = sortedNHIs(byHash)
	sort.Slice(inv.Files, func(i, j int) bool { return inv.Files[i].Path < inv.Files[j].Path })
	sort.Slice(inv.Exposures, func(i, j int) bool {
		a, b := inv.Exposures[i], inv.Exposures[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.ID < b.ID
	})
	stats.Files = files.Load()
	stats.Exposures = int64(len(inv.Exposures))
	stats.Elapsed = time.Since(start)
	if err := ctx.Err(); err != nil {
		return inv, stats, err
	}
	return inv, stats, walkErr
}

// scanFile reads one file and scans it. It touches no shared state.
func (s Scanner) scanFile(path string, opt TreeOptions) fileResult {
	info, err := os.Lstat(path)
	if err != nil || info.Size() > opt.MaxFileSize {
		return fileResult{skipped: true}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileResult{skipped: true}
	}
	if p, ok := ConfigPlatform(path, opt.Platforms); ok {
		res, f := s.parseConfig(Target{Agent: p.Name(), Platform: p, Path: path}, data, nil)
		return fileResult{config: &res, found: f, bytes: int64(len(data))}
	}
	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return fileResult{skipped: true} // binary
	}
	text := string(data)
	var out []Exposure
	for _, f := range opt.Raw.Detect("", text) {
		if f.IsMarker() {
			continue
		}
		line := 1 + strings.Count(text[:max(strings.Index(text, f.Secret), 0)], "\n")
		out = append(out, Exposure{Fingerprint: f.Fingerprint(), Detector: f.Detector,
			Redacted: f.Hint(), Path: path, Line: line})
	}
	return fileResult{exposures: out, bytes: int64(len(data))}
}
