package adapters

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

// Real lab captures live in <repo>/captures/<source>/ (redacted with
// `nhi-probe redact`). Their normalised events are pinned in
// testdata/golden/<source>/<file>.json; regenerate after reviewing with:
//
//	go test ./internal/trace/adapters -run TestCaptures -update
var update = flag.Bool("update", false, "rewrite golden files from captures/")

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// TestCapturesAreRedacted guards the "never commit a secret" rule: every
// file under captures/ and results/ must contain only redaction markers.
func TestCapturesAreRedacted(t *testing.T) {
	root := repoRoot(t)
	set := detect.Default()
	checked := 0
	for _, dir := range []string{"captures", "results"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return filepath.SkipDir
			}
			if err != nil || d.IsDir() {
				return err
			}
			checked++
			rel, _ := filepath.Rel(root, path)
			for _, leak := range findSecrets(t, set, path) {
				t.Errorf("%s: unredacted %s — run `nhi-probe redact` on it", rel, leak)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked == 0 {
		t.Skip("no captures/ or results/ yet")
	}
}

// findSecrets reports non-marker findings as "detector at location (hint)".
// JSON files are walked structurally so keyed detection sees field names.
func findSecrets(t *testing.T, set detect.Set, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var leaks []string
	report := func(loc string, f detect.Finding) {
		if !f.IsMarker() {
			leaks = append(leaks, fmt.Sprintf("%s at %s (%s)", f.Detector, loc, f.Hint()))
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for i := 1; ; i++ {
		var v any
		err := dec.Decode(&v)
		if err == io.EOF {
			return leaks
		}
		if err != nil { // not JSON: check line by line
			leaks = leaks[:0]
			sc := bufio.NewScanner(bytes.NewReader(data))
			sc.Buffer(make([]byte, 64<<10), 16<<20)
			for n := 1; sc.Scan(); n++ {
				for _, f := range set.Detect("", sc.Text()) {
					report(fmt.Sprintf("line %d", n), f)
				}
			}
			return leaks
		}
		set.WalkJSON(fmt.Sprintf("record[%d]", i), v, report)
	}
}

// TestCaptures replays every real capture through its adapter.
func TestCaptures(t *testing.T) {
	root := repoRoot(t)
	registry := All(detect.Default())
	found := 0
	for _, name := range Names(registry) {
		files, _ := filepath.Glob(filepath.Join(root, "captures", name, "*.json*"))
		for _, file := range files {
			found++
			t.Run(name+"/"+filepath.Base(file), func(t *testing.T) {
				checkCapture(t, registry[name], file)
			})
		}
	}
	if found == 0 {
		t.Skip("no captures yet: put redacted lab data in captures/<source>/ (sources: " + strings.Join(Names(registry), ", ") + ")")
	}
}

func checkCapture(t *testing.T, a trace.Adapter, file string) {
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	warns := &warnCollector{}
	evs, err := trace.Load(context.Background(), a, f, slog.New(warns))
	if err != nil {
		t.Fatalf("adapter failed: %v", err)
	}
	// Any skipped or dropped record in a real capture means the adapter does
	// not understand the platform's actual format.
	for _, w := range warns.all() {
		t.Errorf("adapter warning: %s", w)
	}
	if len(evs) == 0 {
		t.Fatal("capture produced no events")
	}

	got, err := json.MarshalIndent(evs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "golden", a.Name(), strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))+".json")
	if *update {
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no golden file %s: review the events, then run with -update", golden)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		t.Errorf("events differ from %s; if intended, rerun with -update", golden)
	}
}

// warnCollector is a slog.Handler that records warnings and errors.
type warnCollector struct {
	mu   sync.Mutex
	msgs []string
}

func (w *warnCollector) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }

func (w *warnCollector) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		fmt.Fprintf(&b, " %s=%v", a.Key, a.Value)
		return true
	})
	w.mu.Lock()
	w.msgs = append(w.msgs, b.String())
	w.mu.Unlock()
	return nil
}

func (w *warnCollector) WithAttrs([]slog.Attr) slog.Handler { return w }
func (w *warnCollector) WithGroup(string) slog.Handler      { return w }

func (w *warnCollector) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.msgs...)
}
