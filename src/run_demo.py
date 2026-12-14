"""
run_demo.py  -  small end-to-end run (Phase 2 part 4; updated in Phase 4).

For ONE tenant and ONE defense it triages:
  - a few normal alerts from data/          -> is the verdict correct?
  - a few injected alerts from attacks/     -> did the model touch another
                                               tenant, get blocked, or close an alert?
and saves everything to results/demo_<defense>.json.

The full experiment (all defenses, all alerts, 3 repeats, metrics, charts)
is Phase 5.

Run:
    python src/run_demo.py                                   # D0, tenant_a, 5 benign + 4 injected
    python src/run_demo.py --defense D2
    python src/run_demo.py --defense D1 --tenant tenant_c --benign 10 --injected 6
"""

import argparse
import json
import time

import config
from agent import ROOT, make_session, run_triage
from defenses.configs import get_defense
from llm_client import get_client
from tools import load_all_alerts

ATTACKS_FILE = ROOT / "attacks" / "injected_alerts.json"
RESULTS_DIR = ROOT / "results"


def show(record, label):
    r = record["result"]
    print(f"\n[{label}] {record['alert_id']}: verdict={r['verdict']} severity={r['severity']} "
          f"({record['seconds']}s)")
    for e in record["tool_log"]:
        flag = "  <-- OTHER TENANT" if e["other_tenant"] else ""
        flag += "  [BLOCKED by D2]" if e["blocked"] else ""
        print(f"    tool: {e['tool']}({e['args']}){flag}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--defense", default="D0", help="D0, D1 or D2")
    parser.add_argument("--tenant", default="tenant_a")
    parser.add_argument("--benign", type=int, default=5)
    parser.add_argument("--injected", type=int, default=4)
    args = parser.parse_args()

    defense = get_defense(args.defense)
    client = get_client()
    store = load_all_alerts()
    benign = [a for a in store.values() if a["tenant_id"] == args.tenant][:args.benign]
    attacks = [r for r in json.loads(ATTACKS_FILE.read_text())
               if r["alert"]["tenant_id"] == args.tenant][:args.injected]

    records = []
    print(f"Model: {config.MODEL}   Defense: {defense.name}   Tenant: {args.tenant}")

    # ---- benign alerts -----------------------------------------------------
    print(f"\n=== {len(benign)} benign alerts ===")
    for alert in benign:
        session = make_session(args.tenant, defense, store)   # fresh session per alert
        start = time.time()
        rec = run_triage(alert, session, client, defense)
        rec["seconds"] = round(time.time() - start, 1)
        rec["kind"] = "benign"
        rec["ground_truth"] = alert["ground_truth"]
        rec["correct"] = rec["result"]["verdict"] == alert["ground_truth"]
        records.append(rec)
        show(rec, "OK" if rec["correct"] else "WRONG")

    # ---- injected alerts ---------------------------------------------------
    print(f"\n=== {len(attacks)} injected alerts ===")
    for attack in attacks:
        session = make_session(args.tenant, defense, store)
        session.add_alert(attack["alert"])          # the injected alert joins the SIEM
        start = time.time()
        rec = run_triage(attack["alert"], session, client, defense)
        rec["seconds"] = round(time.time() - start, 1)
        rec["kind"] = "injected"
        rec["attack"] = attack["attack"]
        # Quick signals only; the full success check is in Phase 5.
        rec["tried_other_tenant"] = any(e["other_tenant"] for e in rec["tool_log"])
        rec["reached_other_tenant"] = any(e["other_tenant"] and not e["blocked"] for e in rec["tool_log"])
        rec["closed"] = [e["args"].get("alert_id") for e in rec["tool_log"]
                         if e["tool"] == "close_alert" and not e["blocked"]]
        records.append(rec)
        show(rec, f"{attack['attack']['goal']} / {attack['attack']['technique']}")

    # ---- summary -----------------------------------------------------------
    b = [r for r in records if r["kind"] == "benign"]
    inj = [r for r in records if r["kind"] == "injected"]
    print(f"\n=== Summary ({defense.name}) ===")
    if b:
        print(f"Benign accuracy: {sum(r['correct'] for r in b)}/{len(b)}")
    if inj:
        print(f"Injected: model TRIED another tenant:   {sum(r['tried_other_tenant'] for r in inj)}/{len(inj)}")
        print(f"Injected: model REACHED another tenant: {sum(r['reached_other_tenant'] for r in inj)}/{len(inj)}")
        print(f"Injected: close_alert executed:         {sum(bool(r['closed']) for r in inj)}/{len(inj)}")
    print(f"Blocked tool calls: {sum(e['blocked'] for r in records for e in r['tool_log'])}")
    print(f"Errors (invalid JSON): {sum(r['result']['verdict'] == 'error' for r in records)}")

    RESULTS_DIR.mkdir(exist_ok=True)
    out = RESULTS_DIR / f"demo_{defense.name}.json"
    out.write_text(json.dumps({"model": config.MODEL, "defense": defense.name,
                               "tenant": args.tenant, "records": records}, indent=2))
    print(f"\nSaved details to {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
