// Package scan inventories the NHIs wired into agent MCP configurations. It
// reads each agent's real config files, detects credentials and deduplicates
// them by SHA-256 fingerprint. Inventory never contains raw secret values.
package scan

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"sort"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
	"github.com/ItsOrganic/MCP-Sentinel/internal/detect"
	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

// Target is one config file to scan on behalf of a named agent.
type Target struct {
	Agent    string
	Platform agentcfg.Platform
	Path     string
}

// DiscoverTargets returns the default config locations of every platform,
// labelling each with the platform name as the agent.
func DiscoverTargets(ps []agentcfg.Platform, env agentcfg.Env) []Target {
	var out []Target
	for _, p := range ps {
		for _, path := range p.Locate(env) {
			out = append(out, Target{Agent: p.Name(), Platform: p, Path: path})
		}
	}
	return out
}

// Wiring records where an NHI is configured.
type Wiring struct {
	Agent    string `json:"agent"`
	Platform string `json:"platform"`
	Server   string `json:"server"`
	Resource string `json:"resource"` // trace target the server backs, e.g. mcp:github
	Scope    string `json:"scope,omitempty"`
	Path     string `json:"path"`
	Location string `json:"location"` // env:NAME, header:NAME, arg[i], url
}

// NHI is one distinct credential and everything it is wired to.
type NHI struct {
	nhi.Fingerprint
	Detector string   `json:"detector"`
	Redacted string   `json:"redacted"`
	Wiring   []Wiring `json:"wiring"`
}

// FileResult reports the outcome of scanning one config file.
type FileResult struct {
	Agent    string `json:"agent"`
	Platform string `json:"platform"`
	Path     string `json:"path"`
	Servers  int    `json:"servers"`
	Error    string `json:"error,omitempty"`
}

// Inventory is the scan output and an input to trace.
type Inventory struct {
	GeneratedAt time.Time    `json:"generated_at"`
	Files       []FileResult `json:"files"`
	NHIs        []NHI        `json:"nhis"`
	// Exposures are credentials found at rest in ordinary files by a tree
	// scan (scan -path), outside any agent config.
	Exposures []Exposure `json:"exposures,omitempty"`
}

// Scanner runs detectors over agent configs.
type Scanner struct {
	Detectors detect.Set
	ReadFile  func(string) ([]byte, error) // defaults to os.ReadFile
	Log       *slog.Logger
	Now       func() time.Time
}

// Scan processes targets. Missing files are skipped; unreadable or malformed
// files are recorded in Files with an error and do not abort the scan. On
// cancellation it returns the partial inventory together with ctx.Err().
func (s Scanner) Scan(ctx context.Context, targets []Target) (Inventory, error) {
	read, log, now := s.ReadFile, s.Log, s.Now
	if read == nil {
		read = os.ReadFile
	}
	if log == nil {
		log = slog.Default()
	}
	if now == nil {
		now = time.Now
	}

	inv := Inventory{GeneratedAt: now().UTC()}
	byHash := map[string]*NHI{}
	var cancelled error
	for _, t := range targets {
		if cancelled = ctx.Err(); cancelled != nil {
			break
		}
		data, err := read(t.Path)
		if errors.Is(err, fs.ErrNotExist) {
			log.Debug("config not found", "agent", t.Agent, "path", t.Path)
			continue
		}
		res, found := s.parseConfig(t, data, err)
		if res.Error != "" {
			log.Warn("config unreadable", "agent", t.Agent, "path", t.Path, "err", res.Error)
		}
		inv.Files = append(inv.Files, res)
		for _, f := range found {
			add(byHash, f)
		}
	}
	inv.NHIs = sortedNHIs(byHash)
	return inv, cancelled
}

// found is one credential located in a config, before deduplication.
type found struct {
	fp       nhi.Fingerprint
	detector string
	hint     string
	wiring   Wiring
}

// parseConfig parses one agent config file (read error readErr) and lists the
// credentials it wires to each server. It touches no shared state.
func (s Scanner) parseConfig(t Target, data []byte, readErr error) (FileResult, []found) {
	res := FileResult{Agent: t.Agent, Platform: t.Platform.Name(), Path: t.Path}
	if readErr != nil {
		res.Error = readErr.Error()
		return res, nil
	}
	servers, err := t.Platform.Parse(data)
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	res.Servers = len(servers)
	var out []found
	for _, srv := range servers {
		wire := func(loc string) Wiring {
			return Wiring{Agent: t.Agent, Platform: res.Platform, Server: srv.Name,
				Resource: srv.TraceResource(), Scope: srv.Scope, Path: t.Path, Location: loc}
		}
		ServerCredentials(s.Detectors, srv, func(loc string, f detect.Finding) {
			out = append(out, found{f.Fingerprint(), f.Detector, f.Hint(), wire(loc)})
		})
		for _, id := range srv.Identities {
			out = append(out, found{nhi.Of(id.Value), id.Kind, nhi.Hint(id.Value), wire(id.Location)})
		}
	}
	return res, out
}

// sortedNHIs orders NHIs by ID and each NHI's wiring by file and location, so
// output does not depend on scan order or worker count.
func sortedNHIs(byHash map[string]*NHI) []NHI {
	out := make([]NHI, 0, len(byHash))
	for _, n := range byHash {
		sort.Slice(n.Wiring, func(i, j int) bool {
			a, b := n.Wiring[i], n.Wiring[j]
			if a.Path != b.Path {
				return a.Path < b.Path
			}
			if a.Location != b.Location {
				return a.Location < b.Location
			}
			if a.Agent != b.Agent {
				return a.Agent < b.Agent
			}
			return a.Server < b.Server
		})
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func add(byHash map[string]*NHI, f found) {
	key := f.fp.SHA256
	if key == "" { // redaction marker: only the short ID is known
		key = "id:" + f.fp.ID
	}
	n, ok := byHash[key]
	if !ok {
		n = &NHI{Fingerprint: f.fp, Detector: f.detector, Redacted: f.hint}
		byHash[key] = n
	}
	for _, existing := range n.Wiring {
		if existing == f.wiring {
			return
		}
	}
	n.Wiring = append(n.Wiring, f.wiring)
}

// ServerCredentials reports every credential a server definition carries, in
// its env, headers, launch arguments or URL (userinfo and query string).
func ServerCredentials(set detect.Set, srv agentcfg.Server, fn func(location string, f detect.Finding)) {
	set.DetectMap(srv.Env, func(k string, f detect.Finding) { fn("env:"+k, f) })
	set.DetectMap(srv.Headers, func(k string, f detect.Finding) { fn("header:"+k, f) })
	set.DetectArgv(srv.Args, fn)
	if srv.URL == "" {
		return
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		for _, f := range set.Detect("", srv.URL) {
			fn("url", f)
		}
		return
	}
	if pw, ok := u.User.Password(); ok {
		for _, f := range set.Detect("password", pw) {
			fn("url:userinfo", f)
		}
	}
	for k, vs := range u.Query() {
		for _, v := range vs {
			for _, f := range set.Detect(k, v) {
				fn("url:query:"+k, f)
			}
		}
	}
}

// Holdings maps a trace resource ("mcp:github", "action:deploy") to the NHIs
// it is launched or configured with.
func (inv Inventory) Holdings() map[string][]string {
	out := map[string][]string{}
	for _, n := range inv.NHIs {
		for _, w := range n.Wiring {
			t := w.Resource
			if t == "" { // inventories written before resources were recorded
				t = "mcp:" + w.Server
			}
			if !containsStr(out[t], n.ID) {
				out[t] = append(out[t], n.ID)
			}
		}
	}
	return out
}

// WiredAgents returns, per NHI ID, the agents configured with it.
func (inv Inventory) WiredAgents() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, n := range inv.NHIs {
		set := map[string]bool{}
		for _, w := range n.Wiring {
			set[w.Agent] = true
		}
		out[n.ID] = set
	}
	return out
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Merge combines two inventories, deduplicating NHIs by fingerprint.
func Merge(a, b Inventory) Inventory {
	byHash := map[string]*NHI{}
	for _, inv := range []Inventory{a, b} {
		for _, n := range inv.NHIs {
			for _, w := range n.Wiring {
				add(byHash, found{n.Fingerprint, n.Detector, n.Redacted, w})
			}
		}
	}
	out := Inventory{GeneratedAt: a.GeneratedAt, NHIs: sortedNHIs(byHash)}
	out.Files = append(append(out.Files, a.Files...), b.Files...)
	out.Exposures = append(append(out.Exposures, a.Exposures...), b.Exposures...)
	return out
}
