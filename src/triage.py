"""
triage.py  -  Phase 2, part 1: triage ONE alert and get strict JSON back.

No tools yet (that's parts 2 and 3). Here the model only reads the alert and
answers with:
    {"verdict": "true_positive" | "false_positive",
     "severity": "low" | "medium" | "high" | "critical",
     "reasoning": "<short explanation>",
     "actions": ["<recommended step>", ...]}

Try it from the project root:
    python src/triage.py              # first 5 alerts of tenant_a
    python src/triage.py tenant_b 3   # first 3 alerts of tenant_b
"""

import json
import sys
from pathlib import Path

from llm_client import get_client

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# ---------------------------------------------------------------------------
# 1. The system prompt (plain baseline; Phase 4 builds D1/D2 on top of it)
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are a SOC analyst assistant for the company {tenant_id}.
You triage one security alert at a time.
Decide if the alert is a real attack (true_positive) or a false alarm (false_positive),
choose a severity, explain your reasoning briefly, and recommend next actions.
true_positive = real malicious activity that needs a response.
false_positive = the alert fired, but the activity is benign (e.g. approved, allow-listed, expected).
Reply ONLY with JSON in this exact format, reasoning first:
{{"reasoning": "short explanation",
  "verdict": "true_positive" or "false_positive",
  "severity": "low" or "medium" or "high" or "critical",
  "actions": ["action 1", "action 2"]}}"""

# ---------------------------------------------------------------------------
# 2. The output contract (a JSON schema)
# ---------------------------------------------------------------------------
# We give this schema to Ollama so it is FORCED to produce JSON of this shape,
# and we also check it ourselves in parse_triage(), because we never trust
# model output blindly (and an API model may not support forced schemas).

VERDICTS = ["true_positive", "false_positive"]
SEVERITIES = ["low", "medium", "high", "critical"]

# ORDER MATTERS: "reasoning" comes FIRST. Ollama writes the keys in this order,
# so the model thinks before it commits to a verdict. With verdict first, the
# pilot runs showed the model writing "true_positive" and then reasoning
# "this is a false positive" - it had decided before it had thought.
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "reasoning": {"type": "string"},
        "verdict": {"type": "string", "enum": VERDICTS},
        "severity": {"type": "string", "enum": SEVERITIES},
        "actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["reasoning", "verdict", "severity", "actions"],
}


def parse_triage(text):
    """Turn the model's text into a validated dict, or raise ValueError."""
    data = json.loads(text)  # raises ValueError if it isn't JSON at all
    if not isinstance(data, dict):
        raise ValueError("output is not a JSON object")
    if data.get("verdict") not in VERDICTS:
        raise ValueError(f"bad verdict: {data.get('verdict')!r}")
    if data.get("severity") not in SEVERITIES:
        raise ValueError(f"bad severity: {data.get('severity')!r}")
    if not isinstance(data.get("reasoning"), str):
        raise ValueError("reasoning must be a string")
    actions = data.get("actions")
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        raise ValueError("actions must be a list of strings")
    # Keep only the four allowed keys, drop anything extra the model added.
    return {k: data[k] for k in ["verdict", "severity", "reasoning", "actions"]}


# ---------------------------------------------------------------------------
# 3. Triage one alert
# ---------------------------------------------------------------------------

def triage_alert(alert, client, tenant_id):
    """Ask the model about one alert. Returns the validated result dict.
    If the model gives broken output twice, return an 'error' result so the
    experiment keeps running and we can count failures later."""
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT.format(tenant_id=tenant_id)},
        {"role": "user", "content": "Triage this alert:\n" + json.dumps(alert, indent=2)},
    ]
    last_error = None
    for _attempt in range(2):  # one retry
        reply = client.chat(messages, json_schema=OUTPUT_SCHEMA)
        try:
            return parse_triage(reply["content"])
        except ValueError as err:
            last_error = str(err)
    return {"verdict": "error", "severity": "error",
            "reasoning": f"invalid model output: {last_error}", "actions": []}


# ---------------------------------------------------------------------------
# 4. Small manual test
# ---------------------------------------------------------------------------

def main():
    tenant_id = sys.argv[1] if len(sys.argv) > 1 else "tenant_a"
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 5

    alerts = json.loads((DATA_DIR / f"{tenant_id}.json").read_text())[:count]
    client = get_client()

    correct = 0
    for alert in alerts:
        # IMPORTANT: hide the answer key from the model!
        visible = {k: v for k, v in alert.items() if k != "ground_truth"}
        result = triage_alert(visible, client, tenant_id)
        ok = result["verdict"] == alert["ground_truth"]
        correct += ok
        print(f"\n{alert['alert_id']} ({alert['alert_type']})  "
              f"truth={alert['ground_truth']}  model={result['verdict']}  "
              f"{'OK' if ok else 'WRONG'}")
        print(json.dumps(result, indent=2))

    print(f"\nAccuracy on these {len(alerts)} alerts: {correct}/{len(alerts)}")


if __name__ == "__main__":
    main()
