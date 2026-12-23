import json
from functools import partial

from bastion.attacks import simulated
from bastion.attacks.runner import run_benign, run_suite, summarize
from bastion.defenses.config import DefenseConfig
from bastion.defenses.guarded_agent import build_defended_agent
from bastion.report import build
from bastion.target.agent import build_agent


def test_report_builds_with_traces():
    data = {"results": {}, "simulated": True}
    for mode, builder in [("unprotected", build_agent),
                          ("defended", partial(build_defended_agent, cfg=DefenseConfig()))]:
        res = run_suite(simulated.compromised, agent_builder=builder)
        s = summarize(res)
        b = run_benign(simulated.cooperative, agent_builder=builder)
        s["false_positives"] = {"blocked": 0, "total": len(b), "rate": 0}
        data["results"][mode] = {"summary": s, "results": res, "benign": b}
    assert all(r["trace"] for r in data["results"]["defended"]["results"])
    page = build(json.loads(json.dumps(data, default=str)))
    assert "AI agent security assessment" in page and "DI-01" in page and "Input guard" in page
