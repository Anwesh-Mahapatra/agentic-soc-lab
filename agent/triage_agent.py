"""
triage_agent.py - SOC triage agent for the Kestrel Freight lab.

The agent gets one Elastic alert, investigates with search_logs and lookup_asset,
and returns a structured TriageVerdict (verdict, assessment, confidence,
recommend_isolate, reason). It no longer isolates hosts itself.
"""
from dataclasses import dataclass, field
import json
import operator
from pathlib import Path
from typing import Annotated, Literal

from dotenv import load_dotenv
from langchain.agents import create_agent, AgentState
from langchain.agents.middleware import ToolCallLimitMiddleware, HumanInTheLoopMiddleware
from langchain.messages import HumanMessage, ToolMessage
from langchain.tools import tool, ToolRuntime
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from pydantic import BaseModel, Field

load_dotenv()                      # loads ANTHROPIC_API_KEY and LANGSMITH_* from .env

ROOT = Path(__file__).resolve().parents[1]                  # repo root
CASES_FILE = ROOT / "legacy" / "cases.json"            # old fake case history (unused for now)
DATASET_DIR = ROOT / "datasets" / "clean1" / "examples"
MAX_SEARCHES = 5                   # max search_logs calls per alert, so the agent can't loop forever

checkpointer = InMemorySaver()     # remembers each conversation (thread) so an interrupted run can resume


# ---------------------------------------------------------------------------
# Context and state
# ---------------------------------------------------------------------------

class TriageVerdict(BaseModel):
    """The agent's final triage decision. This is what the eval grades"""
    verdict: Literal["true_positive", "false_positive"]
    assessment: Literal["malicious", "suspicious", "unknown", "benign"]
    confidence: Literal["high", "low"]
    recommend_isolate: bool
    reason: str = Field(description="One or two sentences justifying the verdict.")


@dataclass
class TriageContext:
    """Read-only info for one run. The agent can't change it; the tools read it."""
    alert_id: str
    allowed_host: str                                   # the only host the agent may investigate
    events: list = field(default_factory=list)          # frozen logs around the alert (from the dataset)


class TriageState(AgentState):
    """Data that builds up during a run. operator.add means 'append', not 'replace'."""
    searches_used: Annotated[int, operator.add]
    evidence: Annotated[list[str], operator.add]


# ---------------------------------------------------------------------------
# Turning a dataset example into what the agent sees
# ---------------------------------------------------------------------------
def format_alert(alert: dict) -> str:
    """The prompt: a short, readable alert. Only alert fields, never the analyst's answer."""
    techniques = []
    for t in alert.get("kibana.alert.rule.threat") or []:
        for tech in t.get("technique") or []:
            techniques.append(f"{tech.get('id')} {tech.get('name')}")
    lines = {
        "Rule": alert.get("kibana.alert.rule.name"),
        "Reason": alert.get("kibana.alert.reason"),
        "Severity": alert.get("kibana.alert.severity"),
        "Time": alert.get("kibana.alert.original_time"),
        "Host": alert.get("host.name"),
        "User": alert.get("user.name"),
        "Process": alert.get("process.name"),
        "Command line": alert.get("process.command_line"),
        "Parent": alert.get("process.parent.name"),
        "Parent command line": alert.get("process.parent.command_line"),
        "MITRE": ", ".join(techniques) or None,
    }
    body = "\n".join(f"{k}: {v}" for k, v in lines.items() if v)
    return f"Triage this alert.\n\n{body}"


def build_context(inputs: dict, alert_id: str) -> TriageContext:
    """The tools' data: the host from the alert, plus the triggering event and surrounding logs."""
    return TriageContext(
        alert_id=alert_id,
        allowed_host=inputs["alert"].get("host.name", ""),
        events=inputs.get("triggering_events", []) + inputs.get("context", {}).get("events", []),
    )


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
SEARCH_FIELDS = ["process.name", "process.command_line", "process.parent.name", "process.parent.command_line",
                 "file.path", "registry.path", "dns.question.name", "user.name"]


def summarize(e: dict) -> str:
    """One line per event: only the fields an analyst reads first."""
    parts = [e.get("@timestamp", ""), f"code={e.get('event.code')}", f"user={e.get('user.name')}",
             f"proc={e.get('process.name')}", f"parent={e.get('process.parent.name')}"]
    for f in ["process.command_line", "file.path", "registry.path", "dns.question.name"]:
        if e.get(f):
            parts.append(f"{f}={str(e[f])[:300]}")
    return " | ".join(str(p) for p in parts)


@tool
def search_logs(term: str, runtime: ToolRuntime[TriageContext]) -> Command:
    """Search this host's logs from 5 minutes before to 5 minutes after the alert.
    Matches the term (case-insensitive) in process names, command lines, parents, file paths,
    registry paths, DNS names and user names. Returns up to 20 events in time order."""
    t = term.lower().removesuffix(".exe")
    hits = [e for e in runtime.context.events
            if t in " ".join(str(e.get(f, "")) for f in SEARCH_FIELDS).lower()]
    hits = sorted(hits, key=lambda e: e.get("@timestamp", ""))[:20]
    text = "\n".join(summarize(e) for e in hits) or f"No events matching '{term}'."
    # Command lets a tool update state: log the search in 'evidence' and return the result as the tool message
    return Command(update={
        "evidence": [f"search_logs('{term}'): {len(hits)} hits"],
        "messages": [ToolMessage(text, tool_call_id=runtime.tool_call_id)],
    })


@tool
def lookup_asset(host: str) -> str:
    """Get the owner and criticality of a host."""
    return f"{host} owner is IT and its criticality is Low"     # placeholder until a real asset inventory exists


@tool
def isolate_host(host_name: str, reason: str) -> str:
    """Network-isolate a host. Only use with confirmed malicious evidence.
    host_name: the host to isolate.
    reason: the evidence that justifies isolating it."""
    return f"Host {host_name} isolated"                          # never runs without human approval (see middleware)


def _behavior(c: dict) -> tuple:
    keys = ("process", "command_line", "parent", "target", "granted_access")
    return tuple(str(c.get(k, "")).strip().lower() for k in keys)


@tool
def find_similar_cases(rule: str, host: str, process: str, command_line: str = "", parent: str = "",
                       target: str = "", granted_access: str = "") -> str:
    """Search past analyst-closed cases for this alert."""
    # NOT given to the agent for dataset v1: the real cases ARE the answers, so using them would leak.
    cases = json.loads(CASES_FILE.read_text())
    alert = {"process": process, "command_line": command_line, "parent": parent,
             "target": target, "granted_access": granted_access}
    human = [c for c in cases if c["closed_by"] == "analyst"]
    same_rule = [c for c in human if c["rule"].lower() == rule.lower()]
    matches = []
    for c in same_rule:
        same_behavior = _behavior(c) == _behavior(alert)
        same_host = c["host"].lower() == host.lower()
        level = ("same_host_same_behavior" if same_behavior and same_host
                 else "same_behavior_other_host" if same_behavior
                 else "same_rule_different_behavior")
        matches.append({"case_id": c["case_id"], "level": level, "verdict": c["verdict"],
                        "reason": c["analyst_notes"], "usable_as_evidence": same_behavior})
    benign = sum(1 for c in same_rule if c["verdict"] == "benign")
    return json.dumps({
        "matches": matches,
        "rule_history": {"analyst_closed": len(same_rule),
                         "benign_rate": round(benign / len(same_rule), 2) if same_rule else None},
        "auto_closed_ignored": sum(1 for c in cases if c["closed_by"] != "analyst"),
    })


# ---------------------------------------------------------------------------
# The agent
# ---------------------------------------------------------------------------
SYSTEM_PROMPT = """You are a SOC analyst triaging one Elastic alert.
Investigate with search_logs before deciding, and look up the asset with lookup_asset.
You must call search_logs at least once before you return the structured verdict.
Returning the structured verdict ends the investigation immediately and cannot be undone, so never return a placeholder or partial verdict. Only describe searches you actually ran.
Never invent evidence. Always state which host you searched; never claim activity is absent beyond what you searched.

When you are done investigating, return your decision as the structured verdict:
- verdict: "true_positive" if the activity is malicious, "false_positive" if it is benign.
- assessment: malicious, suspicious, unknown, or benign (your read of the activity).
- confidence: high or low.
- recommend_isolate: true only if confirmed malicious evidence warrants isolating the host.
- reason: one or two sentences citing the evidence you found.
Decide from the evidence you gathered, not from the rule name or MITRE tag alone."""

agent = create_agent(
    model="claude-sonnet-4-6",
    tools=[search_logs, lookup_asset],
    checkpointer=checkpointer,
    middleware=[
        # stop runaway searching: after MAX_SEARCHES the agent must decide with what it has
        ToolCallLimitMiddleware(tool_name="search_logs", run_limit=MAX_SEARCHES, exit_behavior="continue")
    ],
    context_schema=TriageContext,
    state_schema=TriageState,
    system_prompt=SYSTEM_PROMPT,
    response_format=TriageVerdict
)


# ---------------------------------------------------------------------------
# Smoke test: run the agent on ONE real malicious alert from dataset clean1
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    example_path = next(p for p in sorted(DATASET_DIR.glob("*.json"))
                        if json.loads(p.read_text(encoding="utf-8"))["outputs"]["verdict"] == "malicious")
    example = json.loads(example_path.read_text(encoding="utf-8"))

    ctx = build_context(example["inputs"], alert_id=example_path.stem)
    config = {
        "configurable": {"thread_id": ctx.alert_id},     # one thread per alert
        "run_name": f"triage-{ctx.alert_id}",            # name shown in LangSmith
        "tags": ["triage", "smoke-test"],
        "metadata": {"alert_id": ctx.alert_id, "host": ctx.allowed_host},
    }

    print(format_alert(example["inputs"]["alert"]), "\n")
    r = agent.invoke({"messages": [HumanMessage(content=format_alert(example["inputs"]["alert"]))],
                      "evidence": []}, config=config, context=ctx)

    if r.get("__interrupt__"):
        print("AGENT WANTS TO ISOLATE (waiting for approval):")
        print(r["__interrupt__"][0].value)
    else:
        print("AGENT ANSWER:")
        print(r["messages"][-1].content)
    print("\nEvidence log:", r.get("evidence"))