package trace

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ItsOrganic/MCP-Sentinel/internal/scan"
)

// Labels describes NHIs for display (detector and redacted hint), keyed by ID.
type Labels map[string]string

// LabelsFrom builds display labels from a scan inventory (nil-safe).
func LabelsFrom(inv *scan.Inventory) Labels {
	l := Labels{}
	if inv != nil {
		for _, n := range inv.NHIs {
			l[n.ID] = strings.TrimSpace(n.Detector + " " + n.Redacted)
		}
	}
	return l
}

// WriteJSON writes the graph as a JSON document.
func WriteJSON(w io.Writer, g Graph) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(g)
}

// WriteText writes edges and risks as aligned tables.
func WriteText(w io.Writer, g Graph) error {
	if g.Partial {
		fmt.Fprintln(w, partialNote)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NHI\tAGENT\tPATH\tUSE\tCALLS\tFIRST SEEN\tLAST SEEN")
	for _, e := range g.Edges {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", e.NHI, e.Agent, e.Path,
			strings.Join(e.Uses, "+"), e.Calls, ts(e.FirstSeen), ts(e.LastSeen))
	}
	if len(g.Risks) > 0 {
		fmt.Fprintln(tw, "\nRISK\tNHI\tAGENTS\tDETAIL")
		for _, r := range g.Risks {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Kind, r.NHI, strings.Join(r.Agents, ","), r.Detail)
		}
	}
	return tw.Flush()
}

const partialNote = "# PARTIAL: interrupted; this graph covers only the events read before Ctrl-C"

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// WriteLineage prints, per NHI, its delegation chains as a tree whose leaves
// carry use, call count and time range.
func WriteLineage(w io.Writer, g Graph, labels Labels) error {
	if g.Partial {
		fmt.Fprintln(w, partialNote)
	}
	type node struct {
		name     string
		children []*node
		edge     *Edge
	}
	child := func(n *node, name string) *node {
		for _, c := range n.children {
			if c.name == name {
				return c
			}
		}
		c := &node{name: name}
		n.children = append(n.children, c)
		return c
	}

	roots := map[string]*node{}
	var ids []string
	for i := range g.Edges {
		e := &g.Edges[i]
		r, ok := roots[e.NHI]
		if !ok {
			r = &node{name: e.NHI}
			roots[e.NHI] = r
			ids = append(ids, e.NHI)
		}
		n := r
		for _, hop := range strings.Split(e.Path, PathSep) {
			n = child(n, hop)
		}
		n.edge = e
	}
	sort.Strings(ids)

	var b strings.Builder
	var walk func(n *node, prefix string)
	walk = func(n *node, prefix string) {
		for i, c := range n.children {
			branch, next := "├── ", "│   "
			if i == len(n.children)-1 {
				branch, next = "└── ", "    "
			}
			b.WriteString(prefix + branch + c.name)
			if c.edge != nil {
				fmt.Fprintf(&b, "  [%s, %d calls, %s .. %s]", strings.Join(c.edge.Uses, "+"),
					c.edge.Calls, ts(c.edge.FirstSeen), ts(c.edge.LastSeen))
			}
			b.WriteByte('\n')
			walk(c, prefix+next)
		}
	}
	for _, id := range ids {
		b.WriteString(id)
		if l := labels[id]; l != "" {
			b.WriteString("  (" + l + ")")
		}
		b.WriteByte('\n')
		walk(roots[id], "")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
