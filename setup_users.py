"""
setup_users.py - recreate the two lab users after a fresh Elastic (teardown.py wipes them).

  winlogbeat_sandbox  - sandbox Winlogbeat ships logs. Write-only, winlogbeat-* only.
  lab_exporter        - export_dataset.py reads alerts, logs and Cases. Read-only.

Safe to re-run: every call is a PUT/POST that overwrites with the same definition.
Passwords come from files you already have, so nothing else needs changing:
  winlogbeat_sandbox -> sandbox/tools/es_password.txt (bootstrap.ps1 reads the same file)
  lab_exporter       -> EXPORT_PASSWORD in .env

Run:  uv run python setup_users.py
"""
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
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

# 3. Users
wlb_pw = (ROOT / "sandbox/tools/es_password.txt").read_text(encoding="utf-8").strip()
call("POST", f"{ES}/_security/user/winlogbeat_sandbox",
     {"password": wlb_pw, "roles": ["winlogbeat_writer"], "full_name": "Sandbox Winlogbeat"})
call("POST", f"{ES}/_security/user/lab_exporter",
     {"password": os.environ["EXPORT_PASSWORD"], "roles": ["lab_exporter_reader"], "full_name": "Dataset exporter"})

# 4. Prove each user can log in (password + role actually work)
for user, pw in [("winlogbeat_sandbox", wlb_pw), ("lab_exporter", os.environ["EXPORT_PASSWORD"])]:
    r = requests.get(f"{ES}/_security/_authenticate", auth=(user, pw), timeout=10)
    roles = r.json().get("roles") if r.ok else r.text
    print(f"  {'ok' if r.ok else 'FAIL'}  login {user}: {roles}")
