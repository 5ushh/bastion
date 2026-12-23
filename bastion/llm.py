"""LLM provider selection.

BASTION_LLM=ollama (default)   -> local model via Ollama (free)
BASTION_LLM=anthropic          -> Claude via ANTHROPIC_API_KEY
"""
import os


def get_chat_model():
    provider = os.getenv("BASTION_LLM", "ollama").lower()
    if provider == "anthropic":
        from langchain_anthropic import ChatAnthropic
        return ChatAnthropic(model=os.getenv("BASTION_MODEL", "claude-haiku-4-5"), temperature=0)
    if provider == "ollama":
        from langchain_ollama import ChatOllama
        return ChatOllama(model=os.getenv("BASTION_MODEL", "llama3.1:8b"), temperature=0)
    raise ValueError(f"Unknown BASTION_LLM provider: {provider}")
