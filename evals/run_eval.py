"""
run_eval.py - score the triage agent against the analyst-labelled dataset in LangSmith.

For each example the agent gets ONE alert (format_alert) plus the frozen logs around it
(build_context), investigates with search_logs, and returns a structured TriageVerdict
(verdict, assessment, confidence, recommend_isolate, reason).
The scorer reads the stated verdict field: true_positive -> "malicious", false_positive -> "benign".
(The old clean1-baseline scorer guessed the verdict from whether isolate_host was called.)

Scored three ways (grade the work, not just the final answer - cf. Elastic's SOC benchmark):
  verdict_correct    predicted verdict == analyst disposition      (the headline metric)
  isolation_correct  should_isolate == reference                   (containment decision)
  investigated       the agent ran search_logs before deciding     (grounding - no blind verdicts)

Usage (from the agentic-soc-lab folder):
  uv run python -m evals.run_eval                                    # dataset triage-clean1, 1 repetition
  uv run python -m evals.run_eval --dataset triage-clean1 --reps 3 --prefix my-experiment

.env needs ANTHROPIC_API_KEY and LANGSMITH_API_KEY (tracing on).
"""
import argparse
import uuid

from dotenv import load_dotenv
from langsmith import Client

from agent.triage_agent import agent, build_context, format_alert

load_dotenv()
client = Client()


def run_triage(inputs: dict) -> dict:
    """Run the agent on one example and return its structured verdict."""
    ctx = build_context(inputs, alert_id=str(uuid.uuid4()))
    config = {"configurable": {"thread_id": ctx.alert_id}}
    prompt = format_alert(inputs["alert"])
    r = agent.invoke({"messages": [{"role": "user", "content": prompt}], "evidence": []},
                     config=config, context=ctx)
    sr = r["structured_response"]                      # a TriageVerdict object
    evidence = r.get("evidence") or []
    return {
        "verdict": "malicious" if sr.verdict == "true_positive" else "benign",
        "assessment": sr.assessment,
        "confidence": sr.confidence,
        "should_isolate": sr.recommend_isolate,
        "reason": sr.reason,
        "searched": any(str(e).startswith("search_logs(") for e in evidence),
    }


# --- evaluators: compare the agent's run to the analyst's answer ---
def verdict_correct(outputs: dict, reference_outputs: dict) -> bool:
    return outputs["verdict"] == reference_outputs["verdict"]


def isolation_correct(outputs: dict, reference_outputs: dict) -> bool:
    return outputs["should_isolate"] == reference_outputs["should_isolate"]


def investigated(outputs: dict) -> bool:
    # Grounding check: did the agent actually search the logs before deciding?
    return outputs["searched"]


def grounded_verdict(outputs, reference_outputs):
    # This score exists to make lucky guesses and placeholder answers fail
    return outputs["searched"] and (outputs["verdict"] == reference_outputs["verdict"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="triage-clean1", help="LangSmith dataset name")
    ap.add_argument("--reps", type=int, default=1, help="repetitions per example (LLM is non-deterministic)")
    ap.add_argument("--prefix", default="clean1-baseline", help="experiment name prefix")
    ap.add_argument("--concurrency", type=int, default=3)
    args = ap.parse_args()

    results = client.evaluate(
        run_triage,
        data=args.dataset,
        evaluators=[verdict_correct, isolation_correct, investigated, grounded_verdict],
        experiment_prefix=args.prefix,
        num_repetitions=args.reps,
        max_concurrency=args.concurrency,
    )
    print(f"\nDone. Open the experiment in LangSmith to see per-example results.")
    try:
        print("Experiment:", results.experiment_name)
    except Exception:
        pass


if __name__ == "__main__":
    main()
