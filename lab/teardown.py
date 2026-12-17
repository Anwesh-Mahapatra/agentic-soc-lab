"""
teardown.py - wipe the lab back to zero before a clean dataset rebuild.

What it removes (and nothing else):
  1. datasets/ on disk          (v1 is still in git history: commit bf53397)
  2. Elastic + Kibana data       (docker compose down -v -> fresh cluster, fresh trial)
     then brings the stack back up and waits until both answer
  3. LangSmith datasets listed in LS_DATASETS below (their experiments go with them)

Safety:
  - checks everything first and prints exactly what it will delete
  - you must type WIPE to continue; anything else aborts
  - --dry-run shows the plan and stops

Run from the project folder:
  uv run python -m lab.teardown --dry-run
  uv run python -m lab.teardown
"""
import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import requests
from dotenv import load_dotenv
from langsmith import Client

# Only these LangSmith datasets are ever touched - add names here on purpose, never wildcards
LS_DATASETS = ["triage-v1", "triage-evals"]

ROOT = Path(__file__).resolve().parents[1]   # repo root (this file lives in lab/)
DATASETS_DIR = ROOT / "datasets"
WAIT_SECONDS = 600  # max wait for Elastic + Kibana to come back


def docker(*args):
    print(f"  > docker compose {' '.join(args)}")
    subprocess.run(["docker", "compose", *args], cwd=ROOT, check=True)


def wait_for(name, url, auth, ok):
    deadline = time.time() + WAIT_SECONDS
    while time.time() < deadline:
        try:
            r = requests.get(url, auth=auth, timeout=5)
            if ok(r):
                print(f"  {name} is up")
                return
        except requests.RequestException:
            pass
        time.sleep(10)
    sys.exit(f"  {name} did not come up within {WAIT_SECONDS}s - check `docker compose logs`")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="show the plan, change nothing")
    args = ap.parse_args()

    load_dotenv(ROOT / ".env")
    es_auth = ("elastic", os.environ["ELASTIC_PASSWORD"])

    # ---- preflight: look before deleting ----
    print("Checking...")
    subprocess.run(["docker", "compose", "version"], cwd=ROOT, check=True, capture_output=True)
    ps = subprocess.run(["docker", "compose", "ps", "--format", "{{.Name}}"],
                        cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()

    client = Client()
    ls_found = [n for n in LS_DATASETS if client.has_dataset(dataset_name=n)]

    n_files = sum(1 for p in DATASETS_DIR.rglob("*") if p.is_file()) if DATASETS_DIR.exists() else 0

    print("\nPLAN")
    print(f"  1. delete folder   {DATASETS_DIR}  ({n_files} files)" if n_files or DATASETS_DIR.exists()
          else "  1. datasets/ not present - skip")
    print(f"  2. docker compose down -v  (containers: {', '.join(ps) or 'none running'}; volume esdata WIPED)")
    print("     then docker compose up -d and wait for Elastic + Kibana")
    print(f"  3. delete LangSmith datasets: {', '.join(ls_found) or 'none found - skip'}")
    print("\n  Wiped with the volume (you must recreate them): users winlogbeat_sandbox + lab_exporter,")
    print("  their roles, the winlogbeat ingest pipeline/template, detection rules, cases, trial licence.")

    if args.dry_run:
        print("\nDry run - nothing changed.")
        return

    if input("\nType WIPE to continue: ").strip() != "WIPE":
        sys.exit("Aborted - nothing changed.")

    # ---- 1. local datasets ----
    if DATASETS_DIR.exists():
        shutil.rmtree(DATASETS_DIR)
        print(f"[1] deleted {DATASETS_DIR}")

    # ---- 2. Elastic stack ----
    print("[2] resetting Elastic stack")
    docker("down", "-v")
    docker("up", "-d")
    wait_for("Elasticsearch", "http://localhost:9200", es_auth, lambda r: r.status_code == 200)
    wait_for("Kibana", "http://localhost:5601/api/status", es_auth,
             lambda r: r.status_code == 200 and r.json()["status"]["overall"]["level"] == "available")

    # ---- 3. LangSmith ----
    for name in ls_found:
        client.delete_dataset(dataset_name=name)
        print(f"[3] deleted LangSmith dataset {name}")

    print("\nDone. Next: start the trial in Kibana (Stack Management > License management).")


if __name__ == "__main__":
    main()
