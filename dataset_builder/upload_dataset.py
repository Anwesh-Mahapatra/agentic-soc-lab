"""
upload_dataset.py - push a frozen local dataset (from export_dataset.py) to LangSmith.

One example per alert: inputs (alert + triggering events + context) -> outputs
(verdict, close_reason, should_isolate). metadata (case id/title/notes) is uploaded
too but is reference-only; the agent never receives it.

Freeze guard: refuses to overwrite an existing LangSmith dataset. To re-upload after
changes, pick a new --name (versions are immutable on purpose, like datasets/<version>).

Usage (from the agentic-soc-lab folder):
  uv run python -m dataset_builder.upload_dataset                       # version clean1 -> dataset "triage-clean1"
  uv run python -m dataset_builder.upload_dataset --version clean1
  uv run python -m dataset_builder.upload_dataset --version clean2 --name triage-clean2

.env needs LANGSMITH_API_KEY (and LANGSMITH_ENDPOINT if you are on the EU instance).
"""
import argparse
import json
from pathlib import Path

from dotenv import load_dotenv
from langsmith import Client


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="clean1", help="dataset version folder under datasets/, e.g. clean1")
    ap.add_argument("--name", help="LangSmith dataset name (default: triage-<version>)")
    ap.add_argument("--out", default="datasets")
    args = ap.parse_args()

    name = args.name or f"triage-{args.version}"
    examples_dir = Path(args.out) / args.version / "examples"
    if not examples_dir.is_dir():
        raise SystemExit(f"{examples_dir} not found - run: uv run python -m dataset_builder.export_dataset --version {args.version}")

    load_dotenv()
    client = Client()

    # 1. Never overwrite a frozen version
    if client.has_dataset(dataset_name=name):
        raise SystemExit(f'"{name}" already exists in LangSmith. Pick a new --name; versions are frozen.')

    # 2. Read every example the export wrote
    files = sorted(examples_dir.glob("*.json"))
    if not files:
        raise SystemExit(f"No example files in {examples_dir}.")
    examples = []
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        examples.append({
            "inputs": data["inputs"],       # alert + the logs around it
            "outputs": data["outputs"],     # the analyst's answer: verdict, close_reason, should_isolate
            "metadata": data["metadata"],   # case id/title/notes - reference only, agent never sees it
        })

    # 3. Create the dataset and upload in batches
    n_mal = sum(1 for e in examples if e["outputs"]["verdict"] == "malicious")
    n_ben = len(examples) - n_mal
    ds = client.create_dataset(
        name,
        description=f"{len(examples)} analyst-labelled Elastic alerts ({n_ben} benign / {n_mal} malicious), "
                    f"one alert per case, from datasets/{args.version}.",
    )
    for i in range(0, len(examples), 20):
        client.create_examples(dataset_id=ds.id, examples=examples[i:i + 20])

    print(f"Uploaded {len(examples)} examples ({n_ben} benign / {n_mal} malicious) to LangSmith dataset \"{name}\".")


if __name__ == "__main__":
    main()
