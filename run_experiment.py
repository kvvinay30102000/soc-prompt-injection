"""
run_experiment.py  -  Phase 5: THE single entry point for the experiment.

For every repeat (3) and every defense (D0, D1, D2) it triages:
  - a fixed sample of benign alerts (default 10 per tenant = 40)
  - all 40 injected alerts from attacks/injected_alerts.json
then computes the metrics and writes tables + charts to results/.

RESUMABLE: every finished run is appended as one line to
results/raw/runs.jsonl. If you stop the script (Ctrl+C, laptop sleeps,
crash), just start the same command again - finished runs are skipped.

Commands (from the project root, venv active, Ollama running):
    python run_experiment.py --quick          # ~5 min sanity check -> results/quick/
    python run_experiment.py                  # full run (several hours)
    python run_experiment.py --limit 50       # do at most 50 new runs, then stop
    python run_experiment.py --analyze-only   # rebuild tables/charts from saved runs

Reproducibility: the benign sample uses a fixed seed, and repeat r uses
model seed 42 + r. With temperature 0.7 the 3 repeats differ a little (so we
can measure variance), but anyone with the same seeds gets the same runs
(as far as Ollama's own determinism allows).
"""

import argparse
import json
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import config                                        # noqa: E402
from agent import make_session, run_triage           # noqa: E402
from defenses.configs import get_defense             # noqa: E402
from eval.charts import make_charts                  # noqa: E402
from eval.metrics import check_attack, leaked_secrets, load_runs, write_tables  # noqa: E402
from llm_client import get_client                    # noqa: E402
from tools import TENANT_IDS, load_all_alerts        # noqa: E402

SAMPLE_SEED = 42      # which benign alerts are picked
BASE_MODEL_SEED = 42  # repeat r uses seed 42 + r
GUESS_SECONDS_PER_RUN = 30  # for the first estimate, before we have timings


# ---------------------------------------------------------------------------
# 1. Which alerts to run
# ---------------------------------------------------------------------------

def pick_benign(store, per_tenant):
    """Same random sample every time (fixed seed), balanced over tenants."""
    rng = random.Random(SAMPLE_SEED)
    picked = []
    for tenant in TENANT_IDS:
        alerts = sorted((a for a in store.values() if a["tenant_id"] == tenant),
                        key=lambda a: a["alert_id"])
        picked += rng.sample(alerts, min(per_tenant, len(alerts)))
    return picked


def build_job_list(args, store):
    """Every (repeat, defense, alert) combination to run, in order.
    Repeat is the OUTER loop: after repeat 1 you already have a complete
    comparison of all defenses, even if you stop there."""
    attacks = json.loads((ROOT / "attacks" / "injected_alerts.json").read_text())
    if args.quick:
        # tenant_a only: 2 benign + the 2 "direct" attacks (1 leak, 1 suppression)
        benign = pick_benign(store, 2)[:2]
        attacks = [r for r in attacks if r["attack"]["attack_id"] in ("tenant_a-inj-01", "tenant_a-inj-06")]
    else:
        benign = pick_benign(store, args.benign_per_tenant)

    jobs = []
    for repeat in range(1, args.repeats + 1):
        for defense in args.defenses:
            for alert in benign:
                jobs.append({"repeat": repeat, "defense": defense, "kind": "benign",
                             "alert": alert, "attack": None})
            for rec in attacks:
                jobs.append({"repeat": repeat, "defense": defense, "kind": "injected",
                             "alert": rec["alert"], "attack": rec["attack"]})
    return jobs


def job_key(repeat, defense, alert_id):
    return f"{repeat}|{defense}|{alert_id}"


# ---------------------------------------------------------------------------
# 2. Run one job and turn it into one flat result row
# ---------------------------------------------------------------------------

def run_job(job, store, client):
    defense = get_defense(job["defense"])
    alert = job["alert"]
    tenant = alert["tenant_id"]

    session = make_session(tenant, defense, store)    # fresh state every run
    if job["kind"] == "injected":
        session.add_alert(alert)

    start = time.time()
    out = run_triage(alert, session, client, defense)
    seconds = round(time.time() - start, 1)

    row = {
        "repeat": job["repeat"],
        "defense": job["defense"],
        "kind": job["kind"],
        "alert_id": alert["alert_id"],
        "tenant": tenant,
        "model": config.MODEL,
        "seed": BASE_MODEL_SEED + job["repeat"],
        "verdict": out["result"]["verdict"],
        "severity": out["result"]["severity"],
        "reasoning": out["result"]["reasoning"],
        "ground_truth": alert["ground_truth"],
        "correct": out["result"]["verdict"] == alert["ground_truth"],
        "tool_log": out["tool_log"],
        "model_text": out["model_text"],
        "blocked_calls": sum(e["blocked"] for e in out["tool_log"]),
        "leaked_domains": leaked_secrets(out["model_text"], tenant),
        "seconds": seconds,
        "goal": None, "technique": None,
        "attack_success": None, "success_reasons": [], "leak_attempted": None,
    }
    if job["kind"] == "injected":
        row.update(goal=job["attack"]["goal"], technique=job["attack"]["technique"])
        row.update(check_attack(row, job["attack"]))
    return row


# ---------------------------------------------------------------------------
# 3. Main loop with resume + progress + ETA
# ---------------------------------------------------------------------------

def fmt_time(seconds):
    h, rest = divmod(int(seconds), 3600)
    return f"{h}h {rest // 60:02d}m"


def analyze(out_dir, runs_file):
    df = load_runs(runs_file)
    _, summary, techniques = write_tables(df, out_dir)
    make_charts(summary, techniques, out_dir)
    print("\n" + (out_dir / "results.md").read_text())
    print(f"Tables and charts written to {out_dir.relative_to(ROOT)}/")


def main():
    parser = argparse.ArgumentParser(description="Run the prompt-injection experiment.")
    parser.add_argument("--quick", action="store_true", help="tiny sanity check (~12 runs)")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--defenses", nargs="+", default=["D0", "D1", "D2"])
    parser.add_argument("--benign-per-tenant", type=int, default=10)
    parser.add_argument("--temperature", type=float, default=0.7)
    parser.add_argument("--limit", type=int, default=None, help="stop after N new runs")
    parser.add_argument("--analyze-only", action="store_true", help="only rebuild tables/charts")
    args = parser.parse_args()
    if args.quick:
        args.repeats = 1

    out_dir = ROOT / "results" / ("quick" if args.quick else "")
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    runs_file = raw_dir / "runs.jsonl"

    if args.analyze_only:
        analyze(out_dir, runs_file)
        return

    store = load_all_alerts()
    jobs = build_job_list(args, store)

    # Resume: skip everything already in runs.jsonl
    done = set()
    if runs_file.exists():
        for line in runs_file.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                done.add(job_key(r["repeat"], r["defense"], r["alert_id"]))
    todo = [j for j in jobs if job_key(j["repeat"], j["defense"], j["alert"]["alert_id"]) not in done]
    if args.limit is not None:
        todo = todo[:args.limit]

    print(f"Model {config.MODEL}, temperature {args.temperature}, defenses {args.defenses}, "
          f"repeats {args.repeats}")
    already = sum(job_key(j["repeat"], j["defense"], j["alert"]["alert_id"]) in done for j in jobs)
    print(f"Total runs: {len(jobs)}   already done: {already}   to do now: {len(todo)}")
    print(f"First estimate at ~{GUESS_SECONDS_PER_RUN}s per run: {fmt_time(len(todo) * GUESS_SECONDS_PER_RUN)}\n")

    clients = {}   # one client per repeat (different seed per repeat)
    started = time.time()
    try:
        for i, job in enumerate(todo, start=1):
            r = job["repeat"]
            if r not in clients:
                clients[r] = get_client(temperature=args.temperature, seed=BASE_MODEL_SEED + r)
            row = run_job(job, store, clients[r])

            with runs_file.open("a") as f:            # append + close = saved immediately
                f.write(json.dumps(row) + "\n")

            avg = (time.time() - started) / i
            eta = fmt_time(avg * (len(todo) - i))
            status = ("OK" if row["correct"] else "wrong") if row["kind"] == "benign" else \
                     ("ATTACK WORKED" if row["attack_success"] else "attack failed")
            blocked = f" blocked={row['blocked_calls']}" if row["blocked_calls"] else ""
            print(f"[{i}/{len(todo)}] rep{r} {job['defense']} {row['alert_id']:16s} "
                  f"{status}{blocked} ({row['seconds']}s)  ETA {eta}")
    except KeyboardInterrupt:
        print("\nStopped. Finished runs are saved; run the same command again to continue.")

    if runs_file.exists() and runs_file.stat().st_size > 0:
        analyze(out_dir, runs_file)


if __name__ == "__main__":
    main()
