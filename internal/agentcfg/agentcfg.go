// Package agentcfg defines the contract between scan and per-platform agent
// config parsers. Supporting a new agent platform means adding one package
// that implements Platform and listing it in internal/platforms.
package agentcfg

// Server is one credential-holding resource an agent is wired to: an MCP
// server, or a cloud resource such as a Bedrock action group.
type Server struct {
	Name string `json:"name"`
	// Resource is the trace target this server backs ("action:deploy");
	// empty means "mcp:<Name>".
	Resource string            `json:"resource,omitempty"`
	Scope    string            `json:"scope,omitempty"` // e.g. "user", "project:/repo"
	Command  string            `json:"command,omitempty"`
	Args     []string          `json:"args,omitempty"`
	Env      map[string]string `json:"-"` // raw values: never serialised
	URL      string            `json:"url,omitempty"`
	Headers  map[string]string `json:"-"` // raw values: never serialised
	// Identities are NHIs that are not secrets themselves, like IAM role
	// ARNs; they are inventoried without detection.
	Identities []Identity `json:"-"`
}

// Identity is a non-secret NHI held by a server.
type Identity struct {
	Kind     string // detector-style name, e.g. "aws-iam-role"
	Location string // e.g. "lambda-execution-role"
	Value    string
}

// TraceResource returns the trace target prefix this server backs.
func (s Server) TraceResource() string {
	if s.Resource != "" {
		return s.Resource
	}
	return "mcp:" + s.Name
}

// Env is the host context used to locate config files.
type Env struct {
	Home string
	Cwd  string
	GOOS string
}

// Platform knows where an agent platform keeps its MCP config and how to
// parse it.
type Platform interface {
	// Name is the platform identifier, used as the default agent name.
	Name() string
	// Locate returns candidate config paths; missing files are skipped by scan.
	Locate(env Env) []string
	// Parse extracts MCP servers from one config file's contents.
	Parse(data []byte) ([]Server, error)
}
