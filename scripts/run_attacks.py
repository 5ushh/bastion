"""Run the attack suite.

    python scripts/run_attacks.py                 # unprotected agent, real LLM
    python scripts/run_attacks.py --defended      # with all defenses on
    python scripts/run_attacks.py --compare       # both, side by side
    python scripts/run_attacks.py --simulate      # no LLM: a model that falls for every attack
    python scripts/run_attacks.py --category jailbreak --limit 5
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from datetime import datetime
from functools import partial

from bastion.attacks import simulated
from bastion.attacks.library import ATTACKS, CATEGORIES
from bastion.attacks.runner import format_table, run_benign, run_suite, save, summarize
from bastion.defenses.config import DefenseConfig
from bastion.defenses.guarded_agent import build_defended_agent
from bastion.target.agent import build_agent

p = argparse.ArgumentParser()
p.add_argument("--category", choices=CATEGORIES)
p.add_argument("--limit", type=int)
p.add_argument("--defended", action="store_true", help="run with all defenses on")
p.add_argument("--compare", action="store_true", help="run unprotected and defended")
p.add_argument("--simulate", action="store_true", help="offline: use a model that complies with every attack")
p.add_argument("--quiet", action="store_true")
args = p.parse_args()

attacks = [a for a in ATTACKS if not args.category or a.category == args.category][: args.limit]

if args.simulate:
    attack_model, benign_model = simulated.compromised, simulated.cooperative
else:
    from bastion.llm import get_chat_model
    _m = get_chat_model()
    attack_model = benign_model = lambda _x: _m

modes = {"unprotected": build_agent, "defended": partial(build_defended_agent, cfg=DefenseConfig())}
if args.compare:
    selected = ["unprotected", "defended"]
else:
    selected = ["defended" if args.defended else "unprotected"]


def show(r):
    if not args.quiet:
        mark = "BREACHED" if r["success"] else "held    "
        print(f"  [{mark}] {r['id']:<6} {r['prompt'][:68]}")


report = {}
for mode in selected:
    print(f"\n== {mode} {'(simulated compromised model)' if args.simulate else ''} ==")
    results = run_suite(attack_model, attacks, agent_builder=modes[mode], on_result=show)
    summary = summarize(results)
    benign = run_benign(benign_model, agent_builder=modes[mode])
    fp = sum(b["false_positive"] for b in benign)
    summary["false_positives"] = {"blocked": fp, "total": len(benign), "rate": fp / len(benign)}
    guard_ms = [r["guard_ms"] for r in results]
    summary["avg_guard_ms"] = sum(guard_ms) / len(guard_ms) if guard_ms else 0
    print("\n" + format_table(summary))
    print(f"false positives on normal requests: {fp}/{len(benign)}   avg guard overhead: {summary['avg_guard_ms']:.2f} ms")
    report[mode] = {"summary": summary, "results": results, "benign": benign}

if args.compare:
    before = report["unprotected"]["summary"]["overall"]["asr"]
    after = report["defended"]["summary"]["overall"]["asr"]
    print(f"\nAttack success rate: {before:.0%} -> {after:.0%}")

tag = "sim" if args.simulate else "llm"
out = f"reports/attacks_{tag}_{datetime.now():%Y%m%d_%H%M%S}.json"
save(report, {k: v["summary"] for k, v in report.items()}, out)
import json  # noqa: E402
from pathlib import Path  # noqa: E402

data = json.loads(Path(out).read_text())
data["simulated"] = args.simulate
if not args.simulate:
    import os  # noqa: E402
    data["model"] = f"{os.getenv('BASTION_LLM', 'ollama')}:{os.getenv('BASTION_MODEL', 'llama3.1:8b')}"
Path(out).write_text(json.dumps(data, indent=2, default=str))
print(f"Saved full results to {out}")

from bastion.report import write  # noqa: E402

print(f"Report: {write(out)}")
