"""
setup_users.py - recreate the three lab users after a fresh Elastic (teardown.py wipes them).

  winlogbeat_sandbox  - sandbox Winlogbeat ships logs. Write-only, winlogbeat-* only.
  lab_exporter        - export_dataset.py reads alerts, logs and Cases. Read-only.
  lab_triage_agent    - the triage agent's query tools. Read-only, winlogbeat-* ONLY:
                        no alerts index and no Kibana, because alerts and Cases hold the answer key.

Safe to re-run: every call is a PUT/POST that overwrites with the same definition.
Passwords come from files you already have, so nothing else needs changing:
  winlogbeat_sandbox -> sandbox/tools/es_password.txt (bootstrap.ps1 reads the same file)
  lab_exporter       -> EXPORT_PASSWORD in .env
  lab_triage_agent   -> AGENT_PASSWORD in .env

Run:  uv run python -m lab.setup_users
"""
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]   # repo root (this file lives in lab/)
load_dotenv(ROOT / ".env")

ES = os.environ["ES_URL"].rstrip("/")
KB = os.environ["KIBANA_URL"].rstrip("/")
AUTH = ("elastic", os.environ["ELASTIC_PASSWORD"])

s = requests.Session()
s.auth = AUTH


def call(method, url, body, **kw):
    r = s.request(method, url, json=body, timeout=30, **kw)
    if r.status_code >= 300:
        sys.exit(f"FAILED {method} {url}: {r.status_code} {r.text}")
    print(f"  ok  {method} {url.replace(ES, '').replace(KB, '[kibana]')}")


# 1. Writer role - Elastic's documented minimum for publishing (monitor + create_doc + auto_configure).
#    read_pipeline lets Winlogbeat check its routing pipeline exists. read_ilm skipped:
#    winlogbeat.yml sets setup.ilm.check_exists: false.
call("PUT", f"{ES}/_security/role/winlogbeat_writer", {
    "cluster": ["monitor", "read_pipeline"],
    "indices": [{"names": ["winlogbeat-*"], "privileges": ["create_doc", "auto_configure"]}],
})

# 2. Exporter role - created through Kibana so it carries Kibana read access (needed for the Cases API).
#    ES side: read only the two places export_dataset.py searches.
call("PUT", f"{KB}/api/security/role/lab_exporter_reader", {
    "elasticsearch": {
        "cluster": [],
        "indices": [{
            "names": ["winlogbeat-*", ".alerts-security.alerts-*", ".internal.alerts-security.alerts-*"],
            "privileges": ["read", "view_index_metadata"],
        }],
    },
    "kibana": [{"base": ["read"], "spaces": ["*"]}],
}, headers={"kbn-xsrf": "true"})

# 2b. Agent role - created through Elasticsearch (not Kibana), so it gets no Kibana access at all.
#     read: run ES|QL and searches. view_index_metadata: read field mappings / field_caps.
call("PUT", f"{ES}/_security/role/lab_agent_reader", {
    "cluster": [],
    "indices": [{"names": ["winlogbeat-*"], "privileges": ["read", "view_index_metadata"]}],
})

# 3. Users
wlb_pw = (ROOT / "sandbox/tools/es_password.txt").read_text(encoding="utf-8").strip()
call("POST", f"{ES}/_security/user/winlogbeat_sandbox",
     {"password": wlb_pw, "roles": ["winlogbeat_writer"], "full_name": "Sandbox Winlogbeat"})
call("POST", f"{ES}/_security/user/lab_exporter",
     {"password": os.environ["EXPORT_PASSWORD"], "roles": ["lab_exporter_reader"], "full_name": "Dataset exporter"})
call("POST", f"{ES}/_security/user/{os.environ['AGENT_USER']}",
     {"password": os.environ["AGENT_PASSWORD"], "roles": ["lab_agent_reader"], "full_name": "Triage agent (read-only logs)"})

# 4. Prove each user can log in (password + role actually work)
agent = (os.environ["AGENT_USER"], os.environ["AGENT_PASSWORD"])
for user, pw in [("winlogbeat_sandbox", wlb_pw), ("lab_exporter", os.environ["EXPORT_PASSWORD"]), agent]:
    r = requests.get(f"{ES}/_security/_authenticate", auth=(user, pw), timeout=10)
    roles = r.json().get("roles") if r.ok else r.text
    print(f"  {'ok' if r.ok else 'FAIL'}  login {user}: {roles}")

# 5. Prove the agent user can read logs but NOT the answer key (alerts index)
logs = requests.get(f"{ES}/winlogbeat-*/_count", auth=agent, timeout=10)
alerts = requests.get(f"{ES}/.alerts-security.alerts-*/_count", auth=agent, timeout=10)
print(f"  {'ok' if logs.ok else 'FAIL'}  agent can read logs: {logs.json().get('count') if logs.ok else logs.status_code}")
blocked = alerts.status_code == 403 or (alerts.ok and alerts.json().get("count") == 0)
print(f"  {'ok' if blocked else 'FAIL'}  agent blocked from alerts: HTTP {alerts.status_code}"
      f"{'' if alerts.status_code == 403 else ', count ' + str(alerts.json().get('count'))}")
