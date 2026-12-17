# agentic-soc-lab

An AI triage agent for SOC alerts, tested against real analyst decisions.

A Windows Sandbox host plays a fictional company (Kestrel Freight). Its logs go to Elastic, Elastic's
detection rules raise alerts, an analyst closes each case with a reason, and those closed cases become
the answer key the agent is scored against in LangSmith.

## Layout

| Folder | What lives there |
|---|---|
| `agent/` | The triage agent: its tools, prompt and structured verdict (`triage_agent.py`) |
| `evals/` | Scoring the agent against the answer key in LangSmith (`run_eval.py`) |
| `dataset_builder/` | Freezing analyst-closed cases from Elastic into a dataset, and uploading it to LangSmith |
| `datasets/` | Frozen dataset versions (`clean1`, `clean2`, ...). A version is never edited, only replaced |
| `lab/` | Elastic setup: users and roles, detection rules, case automation, case fields, teardown |
| `sandbox/` | Windows Sandbox config, Sysmon/Winlogbeat config, the benign KestrelCare tool and the attack runner |
| `docs/` | Design notes for each dataset version |
| `legacy/` | Old files kept for reference, not used by the current agent |

## Run it (from the repo root)

```
docker compose up -d                                                   # Elastic + Kibana
uv run python -m lab.setup_users                                       # lab users and roles
uv run python -m dataset_builder.export_dataset --version clean3       # freeze a new dataset
uv run python -m dataset_builder.upload_dataset --version clean3       # push it to LangSmith
uv run python -m evals.run_eval --dataset triage-clean3 --reps 3 --prefix my-experiment
```

Always run from the repo root with `python -m`, so the folders import each other correctly.

## Secrets

All passwords and API keys live in `.env`, which git ignores. The agent queries Elastic as
`lab_triage_agent`, a read-only user that can see the logs but not the alerts or cases.
