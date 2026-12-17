"""
setup_cases_action.py - make every Sysmon rule open/append a Kibana Case automatically.

Grouping (chosen to mirror Google SecOps case grouping as closely as Elastic allows):
  groupingBy host.name   -> alerts on the same host land in the same case
  timeWindow 1d          -> SecOps' maximum grouping window is 24h
  reopenClosedCases off  -> SecOps never reopens a closed case; new alerts start a new case

Elastic's add_rule_actions is NOT idempotent (each run adds another Cases action).
So this script first checks every rule and only adds the action where it is missing.
Re-running is therefore safe.

Run:  uv run python -m lab.setup_cases_action
"""
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]   # repo root (this file lives in lab/)
load_dotenv(ROOT / ".env")
KB = os.environ["KIBANA_URL"].rstrip("/")
s = requests.Session()
s.auth = ("elastic", os.environ["ELASTIC_PASSWORD"])
s.headers.update({"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"})

TAG_QUERY = 'alert.attributes.tags:"Data Source: Sysmon"'
CASES_ACTION = {
    "id": "system-connector-.cases",
    "params": {"subAction": "run", "subActionParams": {
        "groupingBy": ["host.name"], "timeWindow": "1d", "reopenClosedCases": False}},
}


def find(filter_):
    rules, page = [], 1
    while True:
        r = s.get(f"{KB}/api/detection_engine/rules/_find",
                  params={"filter": filter_, "per_page": 500, "page": page}, timeout=120)
        if not r.ok:
            sys.exit(f"  FAIL find: {r.status_code} {r.text[:300]}")
        j = r.json()
        rules += j["data"]
        if page * 500 >= j["total"]:
            return rules
        page += 1


def has_cases(rule):
    return any(a.get("action_type_id") == ".cases" for a in rule.get("actions") or [])


rules = find(TAG_QUERY)
todo = [r["id"] for r in rules if not has_cases(r)]
print(f"Sysmon rules: {len(rules)}  already have Cases action: {len(rules) - len(todo)}  to update: {len(todo)}")

ok = failed = 0
for i in range(0, len(todo), 100):
    chunk = todo[i:i + 100]
    r = s.post(f"{KB}/api/detection_engine/rules/_bulk_action", timeout=600, json={
        "action": "edit", "ids": chunk,
        "edit": [{"type": "add_rule_actions", "value": {"actions": [CASES_ACTION]}}]})
    if not r.ok:
        sys.exit(f"  FAIL bulk edit: {r.status_code} {r.text[:500]}")
    summ = r.json()["attributes"]["summary"]
    ok += summ["succeeded"]; failed += summ["failed"]
    for e in r.json()["attributes"].get("errors", [])[:5]:
        print(f"  error: {e.get('message')}")
print(f"  updated {ok}, failed {failed}")

# Verify: every Sysmon rule has exactly one Cases action
rules = find(TAG_QUERY)
counts = [sum(a.get("action_type_id") == ".cases" for a in r.get("actions") or []) for r in rules]
print(f"Check: {counts.count(1)} rules with exactly 1 Cases action, "
      f"{counts.count(0)} with none, {sum(c > 1 for c in counts)} with duplicates")

# Info: enabled rules outside the Sysmon tag (they get no Cases action)
others = find(f"alert.attributes.enabled:true AND NOT {TAG_QUERY}")
for r in others:
    print(f"  enabled, not Sysmon-tagged: {r['name']}")
