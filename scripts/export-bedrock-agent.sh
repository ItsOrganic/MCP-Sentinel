#!/usr/bin/env bash
# Export a Bedrock agent's configuration as a bundle for:
#   nhi-probe scan -agent NAME=bedrock:bundle.json
# Usage: scripts/export-bedrock-agent.sh AGENT_ID [AGENT_VERSION] > bundle.json
# Needs: aws CLI (read-only bedrock-agent:Get*/List*, lambda:GetFunctionConfiguration), jq.
# The bundle can contain Lambda environment secrets: keep it out of git.
set -euo pipefail
agent_id=${1:?usage: $0 AGENT_ID [AGENT_VERSION]}
version=${2:-DRAFT}

agent=$(aws bedrock-agent get-agent --agent-id "$agent_id" --output json)
groups='[]'
functions='[]'
for gid in $(aws bedrock-agent list-agent-action-groups --agent-id "$agent_id" --agent-version "$version" \
               --query 'actionGroupSummaries[].actionGroupId' --output text); do
  g=$(aws bedrock-agent get-agent-action-group --agent-id "$agent_id" --agent-version "$version" \
        --action-group-id "$gid" --output json)
  groups=$(jq -c --argjson g "$g" '. + [$g]' <<<"$groups")
  lambda=$(jq -r '.agentActionGroup.actionGroupExecutor.lambda // empty' <<<"$g")
  if [[ -n $lambda ]]; then
    f=$(aws lambda get-function-configuration --function-name "$lambda" --output json)
    functions=$(jq -c --argjson f "$f" '. + [$f]' <<<"$functions")
  fi
done
jq -n --argjson agent "$agent" --argjson groups "$groups" --argjson functions "$functions" \
  '{agent: $agent, actionGroups: $groups, functions: $functions}'
