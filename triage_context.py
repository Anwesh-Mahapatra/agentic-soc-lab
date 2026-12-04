from dataclasses import dataclass
import json
import operator
from typing import Annotated
from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain.tools import tool, ToolRuntime
from langchain.messages import HumanMessage, ToolMessage
from langchain.agents import AgentState
from langgraph.types import Command
from langchain.agents.middleware import ToolCallLimitMiddleware
from langchain.agents.middleware import HumanInTheLoopMiddleware
from langgraph.checkpoint.memory import InMemorySaver
from langsmith import traceable

load_dotenv()

checkpointer = InMemorySaver()


MAX_SEARCHES = 3

LOGS = [
    {"host": "sandbox-01", "event_code": "1", "process": "rundll32.exe",
     "command_line": "rundll32.exe /d acproxy.dll,PerformAutochkOperations",
     "parent": "svchost.exe -k netsvcs -p", "rule_tag": "T1218.011 Rundll32"},
    {"host": "sandbox-01", "event_code": "10", "process": "Explorer.EXE",
     "target": "winlogbeat.exe", "granted_access": "0x1410", "rule_tag": "T1055.001 DLL Injection"},
    {"host": "prod-dc-01", "event_code": "1", "process": "powershell.exe",
     "command_line": "powershell -enc SQBFAFgA...", "parent": "winword.exe", "rule_tag": "T1059.001 PowerShell"},
]

@dataclass
class TriageContext:
    alert_id: str
    allowed_host: str

class TriageState(AgentState):
    searches_used: Annotated[int, operator.add]
    evidence: Annotated[list[str], operator.add]


@tool
def lookup_asset(host: str):
    """Get the data related to the asset"""
    return f"{host} owner is IT and it's criticality is Low Severity"


@tool
def search_logs(process_name: str, runtime: ToolRuntime[TriageContext, TriageState]):
    """Search the logs for events created by a process name"""
    host = runtime.context.allowed_host
    want = process_name.lower().removesuffix(".exe")
    results = [e for e in LOGS if e["host"] == host and e["process"].lower().removesuffix(".exe") == want]

    return Command(update={
        "evidence": [f"{process_name} on {host}: {len(results)} events"],
        "messages": [ToolMessage(json.dumps({"host_searched": host, "results": results}), tool_call_id=runtime.tool_call_id)],
    })

@tool
def isolate_host(host_name: str, reason: str):
    """Network-isolate a host. Only use with confirmed malicious evidence.
    host_name: the host to isolate.
    reason: the evidence that justifies isolating it."""
    return f"Host {host_name} Isolated"

agent = create_agent(
    model="claude-sonnet-4-6",
    tools=[search_logs, isolate_host, lookup_asset],
    checkpointer=checkpointer,
    middleware=[
        ToolCallLimitMiddleware(tool_name="search_logs", run_limit=3, exit_behavior="continue"),
        HumanInTheLoopMiddleware(
            interrupt_on={
                "isolate_host": True
            },
            description_prefix="Tool execution requires approval"
        ),
    ],
    context_schema=TriageContext,
    state_schema=TriageState,
    system_prompt="You are a SOC analyst. Use tools for evidence and host isolation. Look up the asset before proposing containment. Never invent evidence. Always state which host you searched. Never claim activity is absent beyond the hosts you searched.",
)

ctx = TriageContext(alert_id="Alert-001", allowed_host="sandbox-01")
config = {
    "configurable": {"thread_id": ctx.alert_id},
    "run_name": f"triage-{ctx.alert_id}",
    "tags": ["triage", "sandbox"],
    "metadata": {"alert_id": ctx.alert_id, "host": ctx.allowed_host},
}
question = "rundll32 on sandbox-01 looks malicious, contain the host."

r = agent.invoke({"messages": [HumanMessage(content=question)], "evidence": []}, config=config, context=ctx)

r2 = agent.invoke(
    Command(resume={"decisions": [{"type": "reject", "message": "Not Malicious"}]}),
    config=config, context=ctx,
)

print(r2["messages"][-1].content)
print(r["__interrupt__"])