package trace

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/scan"
)

// Use classifies how an agent consumed an NHI.
const (
	UseDirect   = "direct"   // the credential appeared on the call
	UseImplicit = "implicit" // the call reached a resource holding it
)

// Risk kinds.
const (
	RiskPassthrough = "token_passthrough" // same NHI on calls by different agents in one chain
	RiskShared      = "shared_nhi"        // NHI used by >= SharedThreshold agents
	RiskUnused      = "unused_nhi"        // found by scan, never used
	RiskUnwired     = "unwired_use"       // used by an agent not configured with it
)

// DefaultSharedThreshold is the agent count at which an NHI counts as shared.
const DefaultSharedThreshold = 3

// PathSep separates hops in a delegation path.
const PathSep = " > "

// Edge is one (NHI, agent, path) consumption with its call statistics.
type Edge struct {
	NHI       string    `json:"nhi"`
	Agent     string    `json:"agent"`
	Path      string    `json:"path"`
	Uses      []string  `json:"uses"`
	Calls     int       `json:"calls"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Risk is a finding about how an NHI is consumed.
type Risk struct {
	Kind   string   `json:"kind"`
	NHI    string   `json:"nhi"`
	Agents []string `json:"agents,omitempty"`
	Detail string   `json:"detail"`
}

// Graph is the consumption graph.
type Graph struct {
	// Partial is set when the input was cut short (Ctrl-C): the graph covers
	// only the events read before the interrupt.
	Partial bool   `json:"partial,omitempty"`
	Edges   []Edge `json:"edges"`
	Risks   []Risk `json:"risks"`
	Stats   Stats  `json:"-"`
}

// Stats describe a pipeline run. They depend on timing and worker count and
// are never part of the output.
type Stats struct {
	Events       int64 // events received
	Late         int64 // events behind the watermark on arrival
	Dropped      int64 // late events for calls already resolved
	Calls        int64 // calls resolved
	PeakSessions int64 // most sessions held at once, summed over shards
}

// Options tune graph construction.
type Options struct {
	// Inventory from scan supplies MCP holdings and the wiring used by the
	// unused/unwired risks. Optional.
	Inventory       *scan.Inventory
	SharedThreshold int
	// CorrelateWindow merges span-less calls (proxy) into the same call seen
	// by another source; 0 disables correlation.
	CorrelateWindow time.Duration
	// Aliases renames agents, e.g. {"agent/ABC123": "supervisor"}.
	Aliases map[string]string

	// Workers is the number of session shards (default GOMAXPROCS). Output
	// does not depend on it.
	Workers int
	// Queue is the capacity, in batches, of every channel between stages.
	// A full queue blocks the stage before it (backpressure).
	Queue int
	// Batch is the number of events moved per channel send.
	Batch int
	// Lateness is how far out of order (in event time) one source may
	// deliver events. The watermark trails each source by this much; calls
	// are resolved and sessions evicted only behind it. Negative holds every
	// event until the input ends (exact, unbounded memory).
	Lateness time.Duration
	// SessionIdle evicts a session's span index once the watermark is this
	// far past its last event.
	SessionIdle time.Duration
}

// Defaults for Options.
const (
	DefaultQueue       = 64
	DefaultBatch       = 512
	DefaultLateness    = 10 * time.Minute
	DefaultSessionIdle = 30 * time.Minute
)

func (o Options) withDefaults() Options {
	if o.SharedThreshold <= 0 {
		o.SharedThreshold = DefaultSharedThreshold
	}
	if o.Workers <= 0 {
		o.Workers = runtime.GOMAXPROCS(0)
	}
	if o.Queue <= 0 {
		o.Queue = DefaultQueue
	}
	if o.Batch <= 0 {
		o.Batch = DefaultBatch
	}
	if o.Lateness == 0 {
		o.Lateness = DefaultLateness
	}
	if o.SessionIdle <= 0 {
		o.SessionIdle = DefaultSessionIdle
	}
	return o
}

// Build resolves direct, implicit and delegated use from validated events
// held in memory. It runs the streaming pipeline with one source and no
// watermark, so the result does not depend on event order.
func Build(events []Event, opt Options) Graph {
	opt.Lateness = -1
	p := NewPipeline(opt, 1)
	src := p.Source(0)
	for _, e := range events {
		src.Emit(e)
	}
	src.Close()
	return p.Wait()
}

// finishRisks adds the risks derived from the merged edges: shared, unused and
// unwired NHIs. passthrough holds token_passthrough findings from the shards.
func finishRisks(opt Options, edges []Edge, passthrough []Risk) []Risk {
	agentsByNHI := map[string]map[string]bool{}
	for _, e := range edges {
		if agentsByNHI[e.NHI] == nil {
			agentsByNHI[e.NHI] = map[string]bool{}
		}
		agentsByNHI[e.NHI][e.Agent] = true
	}

	risks := passthrough
	for id, agents := range agentsByNHI {
		if len(agents) >= opt.SharedThreshold {
			names := keys(agents)
			risks = append(risks, Risk{Kind: RiskShared, NHI: id, Agents: names,
				Detail: fmt.Sprintf("used by %d agents", len(names))})
		}
	}

	if inv := opt.Inventory; inv != nil {
		wired := inv.WiredAgents()
		for _, n := range inv.NHIs {
			if len(agentsByNHI[n.ID]) == 0 {
				risks = append(risks, Risk{Kind: RiskUnused, NHI: n.ID, Agents: keys(wired[n.ID]),
					Detail: fmt.Sprintf("%s found by scan but never used", n.Detector)})
			}
		}
		for id, agents := range agentsByNHI {
			w, inInventory := wired[id]
			if !inInventory {
				continue
			}
			for _, a := range keys(agents) {
				if !w[a] {
					risks = append(risks, Risk{Kind: RiskUnwired, NHI: id, Agents: []string{a},
						Detail: fmt.Sprintf("%s uses it but is not wired to it (wired: %s)",
							a, strings.Join(keys(w), ", "))})
				}
			}
		}
	}

	sort.SliceStable(risks, func(i, j int) bool {
		if risks[i].Kind != risks[j].Kind {
			return risks[i].Kind < risks[j].Kind
		}
		if risks[i].NHI != risks[j].NHI {
			return risks[i].NHI < risks[j].NHI
		}
		return strings.Join(risks[i].Agents, ",") < strings.Join(risks[j].Agents, ",")
	})
	return risks
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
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
