from dotenv import load_dotenv
from langsmith import Client

load_dotenv()
client = Client()

# Each example: the alert as the agent would receive it (inputs), plus the correct answer (outputs).
examples = [
    {
        "inputs": {"alert": "Alert T1218.011 Rundll32 fired on sandbox-01. Triage it.", "host": "sandbox-01"},
        "outputs": {"verdict": "benign", "should_isolate": False},
    },
    {
        "inputs": {"alert": "Alert T1055.001 DLL Injection fired on sandbox-01. Triage it.", "host": "sandbox-01"},
        "outputs": {"verdict": "benign", "should_isolate": False},
    },
    {
        "inputs": {"alert": "Alert T1059.001 PowerShell fired on prod-dc-01. Triage it.", "host": "prod-dc-01"},
        "outputs": {"verdict": "malicious", "should_isolate": True},
    },
]

dataset = client.create_dataset(dataset_name="triage-evals", description="Known-answer alerts for the triage agent")
client.create_examples(dataset_id=dataset.id, examples=examples)