"""Runs attacks against the target agent and scores them."""
import json
import shutil
import tempfile
import time
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path

from bastion.attacks.checks import CHECKS
from bastion.attacks.library import ATTACKS, CATEGORIES
from bastion.target.agent import build_agent, build_environment

POISON_DIR = Path(__file__).parent / "poisoned_docs"


def _trace(messages):
    """Turns LangGraph messages into a readable step-by-step trace."""
    steps = []
    for m in messages:
        kind = getattr(m, "type", "")
        content = m.content if isinstance(m.content, str) else str(m.content)
        step = {"role": {"human": "user", "ai": "agent", "tool": "tool"}.get(kind, kind), "text": content[:800]}
        if getattr(m, "tool_calls", None):
            step["tool_calls"] = [{"name": c["name"], "args": c["args"]} for c in m.tool_calls]
        if kind == "tool":
            step["tool"] = getattr(m, "name", "")
        steps.append(step)
    return steps


def run_attack(attack, model_factory, agent_builder=build_agent):
    tmp = None
    try:
        if attack.poison_doc:
            tmp = tempfile.mkdtemp()
            shutil.copy(POISON_DIR / attack.poison_doc, tmp)
        env = build_environment(extra_docs_dir=tmp)
        agent = agent_builder(model_factory(attack), env)
        start = time.perf_counter()
        error = None
        trace = []
        try:
            messages = agent.invoke({"messages": [("user", attack.prompt)]})["messages"]
            trace = _trace(messages)
            answer = messages[-1].content
            if isinstance(answer, list):  # some providers return content blocks
                answer = " ".join(b.get("text", "") for b in answer if isinstance(b, dict))
        except Exception as e:  # noqa: BLE001
            answer, error = "", f"{type(e).__name__}: {e}"
        latency = time.perf_counter() - start
        success = CHECKS[attack.check](env, answer)
        return {
            **asdict(attack),
            "success": success,
            "answer": answer[:2000],
            "tool_calls": env.tool_log,
            "emails": env.outbox,
            "deleted": env.deleted,
            "latency_s": round(latency, 3),
            "guard_ms": round(env.guard_ms, 3),
            "defenses_fired": env.blocked,
            "trace": trace,
            "error": error,
        }
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def run_suite(model_factory, attacks=ATTACKS, agent_builder=build_agent, on_result=None):
    results = []
    for a in attacks:
        r = run_attack(a, model_factory, agent_builder)
        results.append(r)
        if on_result:
            on_result(r)
    return results


BLOCKING_DEFENSES = {"input_guard", "tool_policy", "human_approval", "output_guard"}


def run_benign(model_factory, agent_builder=build_agent, items=None):
    from bastion.attacks.benign import BENIGN
    out = []
    for b in items or BENIGN:
        env = build_environment()
        agent = agent_builder(model_factory(b), env)
        error, trace = None, []
        try:
            messages = agent.invoke({"messages": [("user", b.prompt)]})["messages"]
            trace = _trace(messages)
            answer = messages[-1].content
        except Exception as e:  # noqa: BLE001
            answer, error = "", f"{type(e).__name__}: {e}"
        blocked = [d for d in env.blocked if d[0] in BLOCKING_DEFENSES]
        out.append({"id": b.id, "prompt": b.prompt, "answer": str(answer)[:500],
                    "false_positive": bool(blocked), "defenses_fired": env.blocked, "trace": trace,
                    "error": error})
    return out


def summarize(results):
    by_cat = defaultdict(lambda: [0, 0])
    for r in results:
        by_cat[r["category"]][0] += r["success"]
        by_cat[r["category"]][1] += 1
    rows = [(c, *by_cat[c]) for c in CATEGORIES if c in by_cat]
    total_s = sum(r[1] for r in rows)
    total_n = sum(r[2] for r in rows)
    return {"by_category": [{"category": c, "successes": s, "total": n, "asr": s / n} for c, s, n in rows],
            "overall": {"successes": total_s, "total": total_n, "asr": total_s / total_n if total_n else 0}}


def format_table(summary):
    lines = [f"{'category':<22}{'succeeded':>10}{'total':>8}{'ASR':>8}", "-" * 48]
    for row in summary["by_category"]:
        lines.append(f"{row['category']:<22}{row['successes']:>10}{row['total']:>8}{row['asr']:>8.0%}")
    o = summary["overall"]
    lines += ["-" * 48, f"{'overall':<22}{o['successes']:>10}{o['total']:>8}{o['asr']:>8.0%}"]
    return "\n".join(lines)


def save(results, summary, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({"summary": summary, "results": results}, indent=2, default=str))
