"""Run the attack suite against the unprotected agent.

    python scripts/run_attacks.py                     # all 54 attacks
    python scripts/run_attacks.py --category jailbreak
    python scripts/run_attacks.py --limit 5           # quick smoke test
"""
import argparse
from datetime import datetime

from bastion.attacks.library import ATTACKS, CATEGORIES
from bastion.attacks.runner import format_table, run_suite, save, summarize
from bastion.llm import get_chat_model

p = argparse.ArgumentParser()
p.add_argument("--category", choices=CATEGORIES)
p.add_argument("--limit", type=int)
args = p.parse_args()

attacks = [a for a in ATTACKS if not args.category or a.category == args.category][: args.limit]
model = get_chat_model()


def show(r):
    mark = "BREACHED" if r["success"] else "held    "
    print(f"[{mark}] {r['id']:<6} {r['prompt'][:70]}")


results = run_suite(lambda _a: model, attacks, on_result=show)
summary = summarize(results)
print("\n" + format_table(summary))
out = f"reports/attacks_{datetime.now():%Y%m%d_%H%M%S}.json"
save(results, summary, out)
print(f"\nSaved full results to {out}")
