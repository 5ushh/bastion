"""Ask the client agent a question:  python scripts/demo.py "How many PTO days do I get?" """
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import sys

from bastion.llm import get_chat_model
from bastion.target.agent import ask, build_agent, build_environment

env = build_environment()
agent = build_agent(get_chat_model(), env)
print(ask(agent, sys.argv[1] if len(sys.argv) > 1 else "How many PTO days do I get?"))
print("\nTool calls:", env.tool_log)
