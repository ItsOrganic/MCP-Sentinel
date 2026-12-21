package bedrock

import (
	"strings"
	"testing"
)

const bundleJSON = `{
 "agent": {"agent": {"agentName": "supervisor", "agentId": "SUP123", "agentResourceRoleArn": "arn:aws:iam::111122223333:role/service-role/AmazonBedrockExecutionRoleForAgents_sup"}},
 "actionGroups": [
   {"agentActionGroup": {"actionGroupName": "github", "actionGroupExecutor": {"lambda": "arn:aws:lambda:us-east-1:111122223333:function:gh-action:3"}}},
   {"agentActionGroup": {"actionGroupName": "user-input", "parentActionGroupSignature": "AMAZON.UserInput"}}
 ],
 "functions": [{"FunctionArn": "arn:aws:lambda:us-east-1:111122223333:function:gh-action", "Role": "arn:aws:iam::111122223333:role/gh-action-exec",
   "Environment": {"Variables": {"GITHUB_TOKEN": "opaque-lambda-secret-1", "LOG_LEVEL": "info"}}}]
}`

func TestParseBundle(t *testing.T) {
	got, err := Platform{}.Parse([]byte(bundleJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want agent + 2 action groups, got %+v", got)
	}
	agent, gh, ui := got[0], got[1], got[2]
	if agent.TraceResource() != "agent:supervisor" || len(agent.Identities) != 1 || !strings.HasSuffix(agent.Identities[0].Value, "_sup") {
		t.Fatalf("agent: %+v", agent)
	}
	if gh.TraceResource() != "action:github" || gh.Env["GITHUB_TOKEN"] == "" ||
		len(gh.Identities) != 1 || gh.Identities[0].Location != "lambda-execution-role" {
		t.Fatalf("github action group: %+v", gh)
	}
	if ui.TraceResource() != "action:user-input" || len(ui.Identities) != 0 {
		t.Fatalf("return-control group: %+v", ui)
	}
}

func TestParseBundleErrors(t *testing.T) {
	for name, in := range map[string]string{
		"not json":         `{`,
		"no agent name":    `{"agent": {"agentId": "X"}}`,
		"missing lambda":   `{"agent": {"agentName": "a"}, "actionGroups": [{"actionGroupName": "g", "actionGroupExecutor": {"lambda": "arn:aws:lambda:r:1:function:f"}}]}`,
		"bad action group": `{"agent": {"agentName": "a"}, "actionGroups": [42]}`,
	} {
		if _, err := (Platform{}).Parse([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}
