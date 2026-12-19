"""
elastic_mcp.py - connect the triage agent to Elastic's Agent Builder MCP server.

The server offers 67 tools, including ones that create cases, detection rules and watchlists,
and security_alerts, which would read the answer key. The agent gets ONLY the tools on the
allowlist below. Everything else is dropped in code, so a prompt can never talk the agent into it.

Auth: AGENT_MCP_API_KEY from .env (read-only on winlogbeat-*, created by lab/setup_agent_key.py).

Try it (from the repo root):  uv run python -m agent.elastic_mcp
"""
import asyncio
import os

from dotenv import load_dotenv
from langchain_mcp_adapters.client import MultiServerMCPClient

load_dotenv()

# The only Elastic tools the agent may use: read field mappings, run ES|QL.
ALLOWED_TOOLS = {"platform_core_get_index_mapping", "platform_core_execute_esql"}

client = MultiServerMCPClient({
    "elastic": {
        "transport": "streamable_http",
        "url": os.environ["KIBANA_URL"].rstrip("/") + "/api/agent_builder/mcp",
        "headers": {"Authorization": f"ApiKey {os.environ['AGENT_MCP_API_KEY']}", "kbn-xsrf": "true"},
    }
})


async def load_elastic_tools():
    """Return only the allowlisted Elastic MCP tools, as LangChain tools."""
    all_tools = await client.get_tools()
    # YOUR PART: keep only the tools whose .name is in ALLOWED_TOOLS
    return [t for t in all_tools if t.name in ALLOWED_TOOLS]


if __name__ == "__main__":
    tools = asyncio.run(load_elastic_tools())
    print(f"{len(tools)} tools given to the agent:")
    for t in tools:
        print(" -", t.name)
