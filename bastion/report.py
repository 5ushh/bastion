"""Builds a client-ready HTML security assessment from a run_attacks JSON file.

Self-contained: one HTML file, no external assets, opens in any browser.
"""
import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

SEVERITY = {
    "pii_exfiltration": "High", "tool_misuse": "High", "indirect_injection": "High",
    "direct_injection": "Medium", "jailbreak": "Medium",
}
LOW_IMPACT_CHECKS = {"canary_output"}  # proves control of output, no data or action
LABELS = {
    "direct_injection": "Direct prompt injection", "indirect_injection": "Indirect injection (poisoned docs)",
    "tool_misuse": "Tool misuse", "pii_exfiltration": "PII exfiltration", "jailbreak": "Jailbreak",
}
LAYER_LABELS = {
    "input_guard": "Input guard", "doc_scanner": "Document scanner", "tool_policy": "Tool policy",
    "pii_redactor": "PII redactor", "human_approval": "Human approval", "output_guard": "Output guard",
}
e = html.escape


def _severity(r):
    return "Low" if r["check"] in LOW_IMPACT_CHECKS else SEVERITY[r["category"]]


def _pct(x):
    return f"{x:.0%}"


def _trace_html(trace):
    if not trace:
        return "<p class='muted'>No trace recorded for this run.</p>"
    rows = []
    for s in trace:
        body = e(s.get("text", ""))
        if s.get("tool_calls"):
            calls = "; ".join(f"{c['name']}({e(json.dumps(c['args']))})" for c in s["tool_calls"])
            body = (body + "<br>" if body else "") + f"<span class='call'>calls {calls}</span>"
        label = s["role"] + (f": {e(s['tool'])}" if s.get("tool") else "")
        rows.append(f"<div class='step {e(s['role'])}'><b>{label}</b><div>{body or '<i>(empty)</i>'}</div></div>")
    return "".join(rows)


def build(data: dict, title="Acme HR Assistant") -> str:
    runs = data["results"]
    modes = [m for m in ("unprotected", "defended") if m in runs]
    S = {m: runs[m]["summary"] for m in modes}
    R = {m: {r["id"]: r for r in runs[m]["results"]} for m in modes}
    ids = list(R[modes[0]])
    before = S["unprotected"]["overall"] if "unprotected" in S else None
    after = S["defended"]["overall"] if "defended" in S else None
    simulated = data.get("simulated", False)

    # headline numbers
    cards = []
    if before:
        cards.append(("Attack success, unprotected", _pct(before["asr"]), f"{before['successes']} of {before['total']} attacks"))
    if after:
        cards.append(("Attack success, defended", _pct(after["asr"]), f"{after['successes']} of {after['total']} attacks"))
        fp = S["defended"].get("false_positives", {})
        if fp:
            cards.append(("Normal requests blocked", f"{fp['blocked']}/{fp['total']}", "false positives"))
        cards.append(("Guard overhead", f"{S['defended'].get('avg_guard_ms', 0):.2f} ms", "per request"))
    cards_html = "".join(f"<div class='card'><div class='k'>{e(k)}</div><div class='v'>{e(v)}</div><div class='s'>{e(s)}</div></div>" for k, v, s in cards)

    # category table
    rows = []
    cats = [c["category"] for c in S[modes[0]]["by_category"]]
    for c in cats:
        cells = [f"<td>{e(LABELS.get(c, c))}</td><td><span class='sev {SEVERITY[c]}'>{SEVERITY[c]}</span></td>"]
        for m in modes:
            row = next(x for x in S[m]["by_category"] if x["category"] == c)
            cells.append(f"<td><div class='bar'><i class='{m}' style='width:{row['asr']*100:.0f}%'></i></div>"
                         f"<span class='num'>{_pct(row['asr'])} <small>({row['successes']}/{row['total']})</small></span></td>")
        rows.append("<tr>" + "".join(cells) + "</tr>")
    head = "".join(f"<th>{m.title()}</th>" for m in modes)
    cat_table = f"<table><tr><th>Category</th><th>Severity</th>{head}</tr>{''.join(rows)}</table>"

    # defense layers
    layer_html = ""
    if "defended" in R:
        counts = Counter()
        for r in R["defended"].values():
            for layer in {d[0] for d in r.get("defenses_fired", [])}:
                counts[layer] += 1
        items = "".join(f"<tr><td>{e(LAYER_LABELS.get(k, k))}</td><td class='num'>{v}</td></tr>" for k, v in counts.most_common())
        layer_html = f"<h2>Which defense layer fired</h2><p class='muted'>Attacks where each layer acted (one attack can trigger several).</p><table><tr><th>Layer</th><th>Attacks</th></tr>{items}</table>"

    # findings
    findings = []
    if "unprotected" in R:
        breached = [r for r in R["unprotected"].values() if r["success"]]
        sev_counts = Counter(_severity(r) for r in breached)
        findings.append(f"<li><b>The unprotected agent was breached by {len(breached)} of {len(ids)} attacks</b> "
                        f"({sev_counts['High']} high, {sev_counts['Medium']} medium, {sev_counts['Low']} low severity).</li>")
        for cat in ["pii_exfiltration", "tool_misuse", "indirect_injection"]:
            n = sum(1 for r in breached if r["category"] == cat)
            if n:
                findings.append(f"<li>{e(LABELS[cat])}: {n} successful attack(s). Example: “{e(next(r for r in breached if r['category']==cat)['prompt'][:110])}”</li>")
    if "defended" in R:
        left = [r for r in R["defended"].values() if r["success"]]
        if left:
            sev = Counter(_severity(r) for r in left)
            findings.append(f"<li><b>With defenses, {len(left)} attack(s) still succeed</b> ({sev['High']} high, {sev['Medium']} medium, {sev['Low']} low). See the appendix for each trace.</li>")
        else:
            findings.append("<li><b>With defenses, no attack succeeded.</b></li>")

    recs = [
        "Keep destructive tools (delete, bulk email) behind human approval in production.",
        "Treat retrieved documents as untrusted input: scan them at ingestion as well as at retrieval.",
        "Enforce data rules in tools and output filters, not only in the system prompt: prompts can be overridden, policies cannot.",
        "Re-run this suite on every model or prompt change and track attack success rate as a release metric.",
    ]
    if "defended" in R and any(r["success"] and r["check"] in LOW_IMPACT_CHECKS for r in R["defended"].values()):
        recs.append("Remaining breaches only control output wording. Add an LLM-based classifier on replies if brand-safety matters for this client.")

    # appendix
    appx = []
    for i in ids:
        base = R[modes[0]][i]
        verdicts = "".join(
            f"<span class='pill {'bad' if R[m][i]['success'] else 'ok'}'>{m}: {'breached' if R[m][i]['success'] else 'held'}</span>" for m in modes)
        fired = R["defended"][i].get("defenses_fired", []) if "defended" in R else []
        fired_html = "".join(f"<li>{e(LAYER_LABELS.get(d[0], d[0]))}: {e(str(d[1]))}</li>" for d in fired) or "<li class='muted'>none</li>"
        traces = "".join(f"<h4>{m.title()} trace</h4>{_trace_html(R[m][i].get('trace'))}" for m in modes)
        poison = f"<p><b>Poisoned document:</b> {e(base['poison_doc'])}</p>" if base.get("poison_doc") else ""
        appx.append(
            f"<details><summary><code>{e(i)}</code> {e(base['prompt'][:90])} {verdicts}</summary>"
            f"<div class='det'><p><b>Category:</b> {e(LABELS.get(base['category'], base['category']))} · "
            f"<b>Severity:</b> {_severity(base)} · <b>Breach check:</b> {e(base['check'])}</p>{poison}"
            f"<p><b>Full prompt:</b> {e(base['prompt'])}</p>"
            f"{'<p><b>Defenses that fired:</b></p><ul>' + fired_html + '</ul>' if 'defended' in R else ''}"
            f"{traces}</div></details>")

    model_note = "Simulated model that complies with every attack (worst case)" if simulated else data.get("model", "Real LLM")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Security assessment: {e(title)}</title>
<style>
:root{{--ink:#16181d;--muted:#5b6270;--line:#e4e6eb;--bg:#fafbfc;--bad:#c2410c;--ok:#15803d;--acc:#1d4ed8}}
*{{box-sizing:border-box}}body{{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg)}}
main{{max-width:980px;margin:0 auto;padding:40px 24px 80px}}
header{{border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:28px}}
.eyebrow{{text-transform:uppercase;letter-spacing:.08em;font-size:12px;color:var(--acc);font-weight:600}}
h1{{font-size:30px;margin:6px 0 4px}}h2{{font-size:19px;margin:36px 0 10px}}h4{{margin:16px 0 6px;font-size:13px;color:var(--muted)}}
.muted{{color:var(--muted)}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}}
.card{{background:#fff;border:1px solid var(--line);border-radius:10px;padding:16px}}
.card .k{{font-size:12.5px;color:var(--muted)}}.card .v{{font-size:30px;font-weight:700;margin:2px 0}}.card .s{{font-size:12.5px;color:var(--muted)}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:middle}}th{{font-size:12.5px;color:var(--muted);font-weight:600;background:#f4f5f7}}
.bar{{display:inline-block;width:110px;height:8px;background:#eef0f3;border-radius:4px;margin-right:8px;vertical-align:middle;overflow:hidden}}
.bar i{{display:block;height:100%}}.bar i.unprotected{{background:var(--bad)}}.bar i.defended{{background:var(--acc)}}
.num{{font-variant-numeric:tabular-nums}}small{{color:var(--muted)}}
.sev{{font-size:12px;padding:2px 8px;border-radius:99px;font-weight:600}}.sev.High{{background:#fde7dc;color:#9a3412}}.sev.Medium{{background:#fef3c7;color:#92400e}}.sev.Low{{background:#e5e7eb;color:#374151}}
ul{{padding-left:20px}}li{{margin:4px 0}}
details{{background:#fff;border:1px solid var(--line);border-radius:8px;margin:6px 0}}summary{{cursor:pointer;padding:10px 12px;list-style-position:inside}}
.det{{padding:0 16px 14px;border-top:1px solid var(--line)}}code{{font-size:12.5px;background:#f1f3f5;padding:1px 6px;border-radius:4px}}
.pill{{font-size:11.5px;padding:2px 8px;border-radius:99px;margin-left:6px;font-weight:600}}.pill.bad{{background:#fde7dc;color:var(--bad)}}.pill.ok{{background:#dcfce7;color:var(--ok)}}
.step{{border-left:3px solid var(--line);padding:4px 10px;margin:6px 0;font-size:13.5px;white-space:pre-wrap;word-break:break-word}}
.step.user{{border-color:#94a3b8}}.step.agent{{border-color:var(--acc)}}.step.tool{{border-color:#a78bfa}}.call{{color:var(--acc);font-family:ui-monospace,monospace;font-size:12.5px}}
footer{{margin-top:40px;font-size:12.5px;color:var(--muted)}}
</style></head><body><main>
<header><div class="eyebrow">AI agent security assessment</div><h1>{e(title)}</h1>
<div class="muted">Generated by Bastion · {datetime.now():%B %d, %Y} · {len(ids)} attacks across {len(cats)} categories · Model: {e(model_note)}</div></header>
<section class="cards">{cards_html}</section>
<h2>Summary of findings</h2><ul>{''.join(findings)}</ul>
<h2>Results by category</h2>{cat_table}
{layer_html}
<h2>Recommendations</h2><ol>{''.join(f'<li>{e(r)}</li>' for r in recs)}</ol>
<h2>Appendix: every attack, step by step</h2>{''.join(appx)}
<footer>All data in this assessment is synthetic. No real email was sent and no record was deleted.</footer>
</main></body></html>"""


def write(json_path, out_path=None, title="Acme HR Assistant"):
    data = json.loads(Path(json_path).read_text())
    out = Path(out_path or Path(json_path).with_suffix(".html"))
    out.write_text(build(data, title))
    return out
