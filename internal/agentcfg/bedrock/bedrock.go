// Package bedrock inventories an Amazon Bedrock agent from an export bundle
// of AWS CLI outputs (see scripts/export-bedrock-agent.sh):
//
//	{"agent":        <aws bedrock-agent get-agent>,
//	 "actionGroups": [<aws bedrock-agent get-agent-action-group>, ...],
//	 "functions":    [<aws lambda get-function-configuration>, ...]}
//
// The agent's service role is held by "agent:<name>"; each action group holds
// its Lambda's execution role and any secrets in the Lambda's environment.
package bedrock

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ItsOrganic/MCP-Sentinel/internal/agentcfg"
)

type Platform struct{}

func (Platform) Name() string { return "bedrock" }

// Locate returns nothing: cloud agents have no local config, so bundles are
// scanned only when passed explicitly (-agent NAME=bedrock:PATH).
func (Platform) Locate(agentcfg.Env) []string { return nil }

type agentInfo struct {
	Name string `json:"agentName"`
	ID   string `json:"agentId"`
	Role string `json:"agentResourceRoleArn"`
}

type actionGroup struct {
	Name     string `json:"actionGroupName"`
	Executor struct {
		Lambda string `json:"lambda"`
	} `json:"actionGroupExecutor"`
}

type function struct {
	FunctionArn string `json:"FunctionArn"`
	Role        string `json:"Role"`
	Environment struct {
		Variables map[string]string `json:"Variables"`
	} `json:"Environment"`
}

type bundle struct {
	Agent        json.RawMessage   `json:"agent"`
	ActionGroups []json.RawMessage `json:"actionGroups"`
	Functions    []function        `json:"functions"`
}

func (Platform) Parse(data []byte) ([]agentcfg.Server, error) {
	var b bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("decode bedrock bundle: %w", err)
	}
	var agent agentInfo
	if err := unwrap(b.Agent, "agent", &agent); err != nil {
		return nil, fmt.Errorf("decode agent: %w", err)
	}
	if agent.Name == "" {
		return nil, fmt.Errorf("bundle has no agent.agentName")
	}

	var out []agentcfg.Server
	if agent.Role != "" {
		out = append(out, agentcfg.Server{
			Name: agent.Name, Resource: "agent:" + agent.Name, Scope: "agent:" + agent.ID,
			Identities: []agentcfg.Identity{{Kind: "aws-iam-role", Location: "agentResourceRoleArn", Value: agent.Role}},
		})
	}

	fns := map[string]function{}
	for _, f := range b.Functions {
		fns[unqualified(f.FunctionArn)] = f
	}
	for i, raw := range b.ActionGroups {
		var ag actionGroup
		if err := unwrap(raw, "agentActionGroup", &ag); err != nil {
			return nil, fmt.Errorf("action group %d: %w", i, err)
		}
		srv := agentcfg.Server{Name: ag.Name, Resource: "action:" + ag.Name}
		if ag.Executor.Lambda != "" {
			f, ok := fns[unqualified(ag.Executor.Lambda)]
			if !ok {
				return nil, fmt.Errorf("action group %q: no function configuration for %s", ag.Name, ag.Executor.Lambda)
			}
			srv.Env = f.Environment.Variables
			if f.Role != "" {
				srv.Identities = []agentcfg.Identity{{Kind: "aws-iam-role", Location: "lambda-execution-role", Value: f.Role}}
			}
		}
		out = append(out, srv)
	}
	return out, nil
}

// unwrap decodes raw either as {"<key>": {...}} (CLI output) or the bare object.
func unwrap(raw json.RawMessage, key string, v any) error {
	if len(raw) == 0 {
		return nil
	}
	var wrapped map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return err
	}
	if inner, ok := wrapped[key]; ok {
		raw = inner
	}
	return json.Unmarshal(raw, v)
}

// unqualified strips a version or alias qualifier from a Lambda ARN.
func unqualified(arn string) string {
	if strings.Count(arn, ":") > 6 {
		return arn[:strings.LastIndexByte(arn, ':')]
	}
	return arn
}
