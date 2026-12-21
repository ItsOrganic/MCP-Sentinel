#!/usr/bin/env python3
"""Invoke a Bedrock agent with tracing on and append each trace part as JSONL.

Usage: capture-bedrock-trace.py AGENT_ID ALIAS_ID SESSION_ID "prompt" >> raw/bedrock-trace.jsonl

The raw output can contain secrets passed as action-group parameters. Redact it
before committing:
  nhi-probe redact -in raw/bedrock-trace.jsonl -out captures/bedrock-trace/run1.jsonl
"""
import json
import sys

import boto3

agent_id, alias_id, session_id, prompt = sys.argv[1:5]
client = boto3.client("bedrock-agent-runtime")
resp = client.invoke_agent(agentId=agent_id, agentAliasId=alias_id, sessionId=session_id,
                           inputText=prompt, enableTrace=True)
for event in resp["completion"]:
    if "trace" in event:
        print(json.dumps(event["trace"], default=str), flush=True)
    elif "chunk" in event:
        sys.stderr.write(event["chunk"]["bytes"].decode(errors="replace"))
sys.stderr.write("\n")
