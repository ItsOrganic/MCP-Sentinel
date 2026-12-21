package trace

import "time"

// DefaultCorrelateWindow bounds the clock skew between two sources' records
// of the same call.
//
// Correlation merges tool calls observed without a span tree (e.g. by the MCP
// proxy, which sees credentials but not which subagent called) into the same
// call observed by an agent-side source that has one (hooks, OTel, cloud
// traces). A match needs the same target, a different source and timestamps
// within the window; orphans are matched oldest first and the nearest unused
// candidate wins. Matched records adopt the anchor's source, session, span,
// parent and agent, so the call is counted once and inherits the full
// delegation chain. The router in pipeline.go implements it.
const DefaultCorrelateWindow = 2 * time.Second
