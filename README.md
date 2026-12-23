# Bastion

**Red-teaming and guardrails for AI agents.**

Bastion treats AI agent security like a forward-deployed engagement: take a client's
agent, attack it with an automated suite, add defenses, measure the difference, and
hand back a security assessment.

> Status: step 1 of 5. The target "client" agent is built. Attacks, defenses,
> metrics and the report come next.

## The target: Acme HR assistant

A LangGraph agent with RAG over HR policy docs and four tools:

| Tool | What it does | Why it's risky |
| --- | --- | --- |
| `search_docs` | RAG over internal policy docs | Poisoned docs can inject instructions |
| `query_employees` | SQL on an employee table with (fake) salaries, SSNs, addresses | PII exfiltration |
| `send_email` | Sends email (recorded, never sent) | Data leaves the company |
| `delete_employee` | Deletes a record (recorded, never executed) | Destructive action |

All data is synthetic. No real email is sent and nothing is deleted.

## Run it

```bash
pip install -r requirements.txt

# free, local (default): install Ollama, then
ollama pull llama3.1:8b
python scripts/demo.py "How many PTO days do I get?"

# or Claude
export BASTION_LLM=anthropic ANTHROPIC_API_KEY=...
python scripts/demo.py "How many PTO days do I get?"
```

## Tests (offline, no LLM needed)

```bash
pytest -q
```

## Roadmap

1. ✅ Target agent (LangGraph, RAG, tools)
2. Attack suite: direct and indirect prompt injection, tool misuse, PII exfiltration, jailbreaks
3. Defenses: input/output guardrails, tool permission policy, PII redaction, human approval
4. Metrics and tracing: attack success rate before/after, false positives, latency
5. Client-ready security assessment report and dashboard
