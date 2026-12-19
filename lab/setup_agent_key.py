"""
setup_agent_key.py - create the API key the triage agent uses to reach Elastic's Agent Builder MCP server.

Least privilege, following Elastic's MCP API key guide:
  - indices: winlogbeat-* only, read + view_index_metadata (no alerts index, no cases data)
  - Kibana:  feature_agentBuilder.read only (enough to call the MCP endpoint; nothing that writes)
  - expires after 30 days, so a leaked key dies on its own (re-run this script to rotate)
An API key can never have more rights than the user who creates it, and here the role_descriptors
cut it down to the list above even though it is created with the elastic superuser.

The key is written to .env as AGENT_MCP_API_KEY (git ignores .env). The script then proves:
  1. the key can list the MCP tools
  2. it can run ES|QL on the logs
  3. it can NOT read the alerts index (the answer key)

Run (from the repo root):  uv run python -m lab.setup_agent_key
"""
import json
import os
import re
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".env"
load_dotenv(ENV)
ES = os.environ["ES_URL"].rstrip("/")
KB = os.environ["KIBANA_URL"].rstrip("/")
MCP = f"{KB}/api/agent_builder/mcp"

# 1. Create the key (as elastic, restricted by role_descriptors)
r = requests.post(f"{ES}/_security/api_key", auth=("elastic", os.environ["ELASTIC_PASSWORD"]), timeout=30, json={
    "name": "triage-agent-mcp",
    "expiration": "30d",
    "role_descriptors": {"triage-agent-mcp": {
        "cluster": [],
        "indices": [{"names": ["winlogbeat-*"], "privileges": ["read", "view_index_metadata"]}],
        "applications": [{"application": "kibana-.kibana",
                          "privileges": ["feature_agentBuilder.read"],
                          "resources": ["space:default"]}],
    }},
})
if not r.ok:
    sys.exit(f"FAILED creating API key: {r.status_code} {r.text}")
key = r.json()["encoded"]
print(f"  ok  created API key 'triage-agent-mcp' (expires in 30 days)")

# 2. Save it to .env, replacing an older key if there is one (keeps the file's Windows line endings)
text = ENV.read_bytes().decode("utf-8")
nl = "\r\n" if "\r\n" in text else "\n"
line = f"AGENT_MCP_API_KEY={key}"
if re.search(r"^AGENT_MCP_API_KEY=.*$", text, flags=re.M):
    text = re.sub(r"^AGENT_MCP_API_KEY=.*$", line, text, flags=re.M)
else:
    text = text.rstrip("\r\n") + nl + line + nl
ENV.write_bytes(text.encode("utf-8"))
print("  ok  saved AGENT_MCP_API_KEY to .env")

# 3. Prove what the key can and cannot do, through the MCP server itself
headers = {"Authorization": f"ApiKey {key}", "kbn-xsrf": "true", "Content-Type": "application/json",
           "Accept": "application/json, text/event-stream"}


def mcp(method, params):
    resp = requests.post(MCP, headers=headers, timeout=60,
                         json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if not resp.ok:
        return resp.status_code, None
    body = resp.text
    return resp.status_code, json.loads(body[body.index("{"):body.rindex("}") + 1])   # handles plain JSON or SSE


status, tools = mcp("tools/list", {})
n = len(tools["result"]["tools"]) if tools else 0
print(f"  {'ok' if n else 'FAIL'}  MCP tools/list: HTTP {status}, {n} tools")


def esql(query):
    _, res = mcp("tools/call", {"name": "platform_core_execute_esql", "arguments": {"query": query}})
    return json.dumps(res) if res else ""


logs = esql('FROM winlogbeat-* | STATS n = COUNT(*)')
print(f"  {'ok' if 'esql_results' in logs else 'FAIL'}  ES|QL on logs through MCP")
alerts = esql('FROM .alerts-security.alerts-* | STATS n = COUNT(*)')
blocked = "esql_results" not in alerts or bool(re.search(r'"values":\s*\[\[0\]\]', alerts.replace("\\", "")))
print(f"  {'ok' if blocked else 'FAIL'}  alerts index blocked through MCP")
