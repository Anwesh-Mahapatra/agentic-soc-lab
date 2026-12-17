"""
setup_rules.py - install Elastic's prebuilt detection rules and enable only the ones our data can feed.

Why only "Data Source: Sysmon":
  the lab ships Sysmon + Windows event logs via Winlogbeat. Many Windows rules are written for
  Elastic Defend (which we don't run) - enabled, they'd never fire or would fail. A production SOC
  enables rules per data source it actually collects; this is the same idea.

Safe to re-run: install only adds/updates Elastic rules, and enable is idempotent.
Rules run with the privileges of the user who enabled them (here: elastic).

Run:  uv run python -m lab.setup_rules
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


def check(r, what):
    if not r.ok:
        sys.exit(f"  FAIL {what}: {r.status_code} {r.text[:500]}")
    return r.json()


def count(filter_):
    r = s.get(f"{KB}/api/detection_engine/rules/_find", params={"filter": filter_, "per_page": 1}, timeout=60)
    return check(r, f"count {filter_}")["total"]


# 1. Install / update all Elastic prebuilt rules (Kibana downloads the rules package - needs internet)
print("Installing prebuilt rules (can take a few minutes)...")
res = check(s.put(f"{KB}/api/detection_engine/rules/prepackaged", timeout=900), "install prebuilt rules")
print(f"  installed {res['rules_installed']}, updated {res['rules_updated']}")
print(f"  rules in Kibana now: {count('alert.attributes.params.immutable:true')}")

# 2. Enable only the Sysmon-tagged rules
target = count(TAG_QUERY)
print(f"Enabling {target} rules tagged 'Data Source: Sysmon'...")
res = check(s.post(f"{KB}/api/detection_engine/rules/_bulk_action",
                   json={"action": "enable", "query": TAG_QUERY}, timeout=900), "bulk enable")
summ = res["attributes"]["summary"]
print(f"  succeeded {summ['succeeded']}, failed {summ['failed']}, skipped {summ['skipped']}, total {summ['total']}")
for e in res["attributes"].get("errors", [])[:10]:
    print(f"  error: {e.get('message')} ({len(e.get('rules', []))} rules)")

# 3. What is actually enabled now (should equal the Sysmon count unless something else was on)
print(f"Enabled rules in total: {count('alert.attributes.enabled:true')}")
