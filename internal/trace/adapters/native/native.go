// Package native reads events already in the normalised trace format, e.g.
// hand-written holdings ("Lambda role R holds NHI x") or other tools' output.
package native

import (
	"context"
	"io"
	"log/slog"

	"github.com/ItsOrganic/MCP-Sentinel/internal/trace"
)

type Adapter struct{}

func (Adapter) Name() string { return "events" }

func (a Adapter) Parse(ctx context.Context, r io.Reader, log *slog.Logger, emit func(trace.Event)) error {
	return trace.EachJSONLine(ctx, r, log, a.Name(), emit)
}
