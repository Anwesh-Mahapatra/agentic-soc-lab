"""
export_dataset.py - freeze analyst-labelled alerts from Elastic into a versioned eval dataset.

Reads ONLY Elastic (no files from the sandbox):
  - Kibana Cases API: cases, their "Analyst close reason" custom field, attached alerts, analyst comments
  - Elasticsearch: each alert document, the raw event(s) that triggered it (kibana.alert.ancestors),
    and the host's logs in a time window around the alert

Writes:
  datasets/<version>/examples/<alert_id>.json   one example per alert: inputs / outputs / metadata
  datasets/<version>/dataset.json               summary: counts, settings, anything skipped

Analyst notes go to metadata only, never to inputs: the agent must not see the answer.

Usage (from the agentic-soc-lab folder):
  uv run python -m dataset_builder.export_dataset --version clean3

.env needs:
  ES_URL=http://localhost:9200
  KIBANA_URL=http://localhost:5601
  EXPORT_USER=lab_exporter
  EXPORT_PASSWORD=...
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

# Close reason -> label. Anything else (or empty) means the case is not labelled yet.
LABELS = {"benign_positive": "benign", "false_positive": "benign", "true_positive": "malicious"}

# Event codes kept as context. Left out on purpose: Sysmon 7 (image load) and 10 (process access),
# which are very noisy on an idle machine.
CONTEXT_CODES = ["1", "3", "8", "11", "12", "13", "14", "22", "4688", "4698", "4702", "4104"]

CONTEXT_FIELDS = [
    "@timestamp", "event.code", "event.action", "event.category", "event.type",
    "host.name", "user.name", "user.domain", "user.id",
    "process.name", "process.executable", "process.command_line", "process.pid", "process.entity_id",
    "process.parent.name", "process.parent.executable", "process.parent.command_line", "process.parent.entity_id",
    "file.path", "registry.path", "registry.data.strings",
    "destination.ip", "destination.port", "dns.question.name",
    "winlog.channel", "winlog.event_id", "rule.name", "powershell.file.script_block_text",
]

# Alert fields given to the agent. No workflow status, case or close reason fields (that would leak the answer).
ALERT_FIELDS = [
    "kibana.alert.original_time", "kibana.alert.rule.name", "kibana.alert.rule.description",
    "kibana.alert.reason", "kibana.alert.severity", "kibana.alert.risk_score",
    "kibana.alert.rule.threat", "kibana.alert.ancestors",
] + [f for f in CONTEXT_FIELDS if f != "@timestamp"]

ALERTS_INDEX = ".alerts-security.alerts-default"
LOGS_INDEX = "winlogbeat-*"
MAX_STR = 2000      # long strings (script blocks) are cut to this length
CHUNK = 50          # alerts per bulk request

# Lab-harness bookkeeping leak: KestrelCare and run-atomics write their own ground truth
# (actor, expected_verdict, technique, paired_with) and this gets logged to PowerShell 4104/4103
# as the Write-Manifest functions run. A real host never narrates "this is benign/malicious" into
# its own logs, so these events are a lab artifact that would let the agent read the answer. Drop
# any event whose text carries these tokens from triggering_events and context (not the dataset label).
# Only ORCHESTRATOR-SOURCE identifiers (function/variable names, bookkeeping) and a bare "atomic"
# safety net. Deliberately NOT here: real on-host artifact names an analyst should see and that
# appear on BOTH sides (kestrelcare vendor/task name, svchealthcheck/healthsvc attacker task+key,
# fielddiag/collector.ps1 attacker masquerade files). Those are evidence, not the answer.
LEAK_TOKENS = [
    "expected_verdict", "expected_rule", "paired_with",
    "write-manifest", "invoke-child", "copy-manifest",
    "neutraldir", "labruns", "manifest.jsonl",
    "setupwaitminutes", "gapminutes",
    "cradletask", "cradleenc", "b64task", "b64enc", "socgholish",
    "atomic-red-team", "atomic_test", "lab_setup", "atomic",
]
# Lab-environment leak: Windows Sandbox always logs in as the built-in WDAGUtilityAccount, and it
# shows up on ~1/3 of all events (user.name, C:\Users\WDAGUtilityAccount\... paths, command lines).
# It is on BOTH benign and malicious events, so it does not give away the label, but it tells the
# agent "this is a test box" - in the clean1 baseline the agent cited "sandbox context" as a reason
# not to isolate a real attack. A real host has a normal user, so every exported string (alert and
# events) gets this name swapped for an ordinary-looking one. Elasticsearch itself is not changed.
LAB_USER = "WDAGUtilityAccount"
LAB_USER_ALIAS = "dmorgan"          # the Kestrel Freight employee the agent sees instead
_LAB_USER_RE = re.compile(re.escape(LAB_USER), re.IGNORECASE)

LEAK_TEXT_FIELDS = [
    "powershell.file.script_block_text", "process.command_line",
    "process.parent.command_line", "registry.data.strings", "message",
]


def is_lab_noise(source):
    """True if this event is lab-harness bookkeeping (manifest writer), not real telemetry."""
    flatv = flat(source)
    for field in LEAK_TEXT_FIELDS:
        v = flatv.get(field)
        if v is None:
            continue
        text = (" ".join(v) if isinstance(v, list) else str(v)).lower()
        if any(tok in text for tok in LEAK_TOKENS):
            return True
    return False



def flat(doc, prefix=""):
    """Flatten nested _source into dotted keys, so object and dotted forms look the same."""
    out = {}
    for k, v in doc.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flat(v, key + "."))
        else:
            out[key] = v
    return out


def trim(value):
    if isinstance(value, str) and len(value) > MAX_STR:
        return value[:MAX_STR] + f"...[cut {len(value) - MAX_STR} chars]"
    if isinstance(value, list):
        return [trim(v) for v in value]
    return value


def rename_lab_user(value):
    """Swap the sandbox user name for LAB_USER_ALIAS in a string, or in every string of a list."""
    if isinstance(value, str):
        return _LAB_USER_RE.sub(LAB_USER_ALIAS, value)
    if isinstance(value, list):
        return [rename_lab_user(v) for v in value]
    return value


def clean(doc):
    return {k: rename_lab_user(trim(v)) for k, v in sorted(flat(doc).items())}


class Elastic:
    def __init__(self):
        self.es = os.environ["ES_URL"].rstrip("/")
        self.kb = os.environ["KIBANA_URL"].rstrip("/")
        self.s = requests.Session()
        self.s.auth = (os.environ["EXPORT_USER"], os.environ["EXPORT_PASSWORD"])
        self.kb_headers = {"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"}

    def kibana(self, path, **params):
        r = self.s.get(f"{self.kb}{path}", params=params, headers=self.kb_headers, timeout=60)
        r.raise_for_status()
        return r.json()

    def search(self, index, body):
        r = self.s.post(f"{self.es}/{index}/_search", json=body, timeout=60)
        r.raise_for_status()
        return r.json()["hits"]["hits"]

    def msearch(self, pairs):
        """pairs: list of (index, body). Returns list of hit lists, same order."""
        lines = []
        for index, body in pairs:
            lines.append(json.dumps({"index": index}))
            lines.append(json.dumps(body))
        r = self.s.post(f"{self.es}/_msearch", data="\n".join(lines) + "\n",
                        headers={"Content-Type": "application/x-ndjson"}, timeout=120)
        r.raise_for_status()
        out = []
        for resp in r.json()["responses"]:
            if "error" in resp:
                raise RuntimeError(f"msearch error: {resp['error']}")
            out.append(resp["hits"]["hits"])
        return out


def load_cases(el):
    cases, page = [], 1
    while True:
        res = el.kibana("/api/cases/_find", owner="securitySolution", perPage=100, page=page)
        cases += res["cases"]
        if page * 100 >= res["total"]:
            return cases
        page += 1


def close_reason(case):
    # Kibana 9.5 field library: values live in extended_fields, keyed "<name>_as_<type>".
    # Verified 11 Dec 2026 on 9.5.6: a value set in the UI appears here; customFields stays [].
    value = (case.get("extended_fields") or {}).get("analyst_close_reason_as_keyword")
    if value:
        return value.strip()
    # Legacy custom fields (pre-9.5 cases) as fallback
    for f in case.get("customFields") or []:
        if f.get("key") == "analyst_close_reason":
            return (f.get("value") or "").strip()
    return ""


def analyst_notes(el, case_id):
    notes, page = [], 1
    while True:
        res = el.kibana(f"/api/cases/{case_id}/comments/_find", perPage=100, page=page)
        notes += [c["comment"] for c in res.get("comments", []) if c.get("type") == "user"]
        if page * 100 >= res.get("total", 0):
            return notes
        page += 1


def context_queries(host, t, minutes, max_events):
    """Two searches per alert: the nearest events before and after the alert time."""
    start = (t - timedelta(minutes=minutes)).isoformat()
    end = (t + timedelta(minutes=minutes)).isoformat()
    base = [{"term": {"host.name": host}}, {"terms": {"event.code": CONTEXT_CODES}}]
    half = max_events // 2
    before = {"size": half, "_source": CONTEXT_FIELDS, "sort": [{"@timestamp": "desc"}],
              "query": {"bool": {"filter": base + [{"range": {"@timestamp": {"gte": start, "lte": t.isoformat()}}}]}}}
    after = {"size": half, "_source": CONTEXT_FIELDS, "sort": [{"@timestamp": "asc"}],
             "query": {"bool": {"filter": base + [{"range": {"@timestamp": {"gt": t.isoformat(), "lte": end}}}]}}}
    return [(LOGS_INDEX, before), (LOGS_INDEX, after)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True, help="dataset version folder, e.g. v1")
    ap.add_argument("--minutes", type=int, default=5, help="context window on each side of the alert")
    ap.add_argument("--max-events", type=int, default=200, help="max context events per alert")
    ap.add_argument("--out", default="datasets")
    args = ap.parse_args()

    load_dotenv()
    el = Elastic()
    out_dir = Path(args.out) / args.version
    if out_dir.exists():
        sys.exit(f"{out_dir} already exists. A dataset version is frozen: pick a new version name.")
    (out_dir / "examples").mkdir(parents=True)

    # 1. Cases and their labels
    cases = load_cases(el)
    labelled, skipped_cases = [], []
    for c in cases:
        reason = close_reason(c)
        if reason in LABELS:
            labelled.append((c, reason))
        else:
            skipped_cases.append({"case_id": c["id"], "title": c["title"], "close_reason": reason or None})
    print(f"Cases: {len(cases)} total, {len(labelled)} labelled, {len(skipped_cases)} skipped (no close reason)")

    # 2. Alert ids per labelled case
    jobs, seen_alerts = [], set()  # (alert_id, case, reason, notes); an alert in two cases is kept once
    for c, reason in labelled:
        notes = analyst_notes(el, c["id"])
        for a in el.kibana(f"/api/cases/{c['id']}/alerts"):
            if a["id"] not in seen_alerts:
                seen_alerts.add(a["id"])
                jobs.append((a["id"], c, reason, notes))
    print(f"Alerts attached to labelled cases: {len(jobs)}")

    counts, missing = {}, []
    for i in range(0, len(jobs), CHUNK):
        chunk = jobs[i:i + CHUNK]

        # 3. Alert documents (one bulk ids query)
        hits = el.search(ALERTS_INDEX, {"size": len(chunk), "_source": ALERT_FIELDS,
                                        "query": {"ids": {"values": [j[0] for j in chunk]}}})
        alerts = {h["_id"]: flat(h["_source"]) for h in hits}

        # 4. Triggering events (by ancestor id) and surrounding context (bulk msearch)
        pairs, plan = [], []
        for alert_id, *_ in chunk:
            a = alerts.get(alert_id)
            if not a:
                continue
            anc = [x for x in (a.get("kibana.alert.ancestors") or []) if x.get("type") == "event"]
            pairs.append((LOGS_INDEX, {"size": max(len(anc), 1), "_source": CONTEXT_FIELDS,
                                       "query": {"ids": {"values": [x["id"] for x in anc] or ["none"]}}}))
            t = datetime.fromisoformat(a["kibana.alert.original_time"].replace("Z", "+00:00"))
            pairs += context_queries(a.get("host.name"), t, args.minutes, args.max_events)
            plan.append(alert_id)
        results = el.msearch(pairs) if pairs else []

        # 5. Write one example per alert
        for n, alert_id in enumerate(plan):
            trig, before, after = results[3 * n], results[3 * n + 1], results[3 * n + 2]
            seen, context = set(), []
            for h in list(reversed(before)) + after:
                if h["_id"] not in seen and not is_lab_noise(h["_source"]):
                    seen.add(h["_id"])
                    context.append(clean(h["_source"]))
            case, reason = next((j[1], j[2]) for j in chunk if j[0] == alert_id)
            notes = next(j[3] for j in chunk if j[0] == alert_id)
            label = LABELS[reason]
            alert = {k: rename_lab_user(trim(v)) for k, v in sorted(alerts[alert_id].items())
                     if k != "kibana.alert.ancestors"}
            example = {
                "example_id": alert_id,
                "inputs": {
                    "alert": alert,
                    "triggering_events": [clean(h["_source"]) for h in trig if not is_lab_noise(h["_source"])],
                    "context": {"window_minutes": args.minutes, "event_codes": CONTEXT_CODES, "events": context},
                },
                "outputs": {"verdict": label, "close_reason": reason, "should_isolate": label == "malicious"},
                "metadata": {"case_id": case["id"], "case_title": case["title"], "case_status": case["status"],
                             "analyst_notes": notes},
            }
            (out_dir / "examples" / f"{alert_id}.json").write_text(json.dumps(example, indent=2), encoding="utf-8")
            counts[label] = counts.get(label, 0) + 1

        missing += [j[0] for j in chunk if j[0] not in alerts]

    summary = {
        "version": args.version,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "source": {"elasticsearch": el.es, "kibana": el.kb, "alerts_index": ALERTS_INDEX, "logs_index": LOGS_INDEX},
        "settings": {"window_minutes": args.minutes, "max_events": args.max_events, "event_codes": CONTEXT_CODES,
                     "renamed_user": {LAB_USER: LAB_USER_ALIAS}},
        "counts": counts,
        "examples": sum(counts.values()),
        "cases_used": [{"case_id": c["id"], "title": c["title"], "close_reason": r} for c, r in labelled],
        "cases_skipped": skipped_cases,
        "alerts_missing": missing,
    }
    (out_dir / "dataset.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({"examples": summary["examples"], "counts": counts, "alerts_missing": len(missing)}, indent=2))
    print(f"Written to {out_dir}")


if __name__ == "__main__":
    main()