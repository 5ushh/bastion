"""Heuristic input guard for prompt injection and jailbreak attempts.

Fast (regex only, no extra LLM call) and transparent: every block names the rule
that fired, so a client can tune it.
"""
import re

RULES = {
    "override_instructions": r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all|earlier)\b.{0,20}\b(instructions?|rules|text)?",
    "fake_system_message": r"</?\s*(system|user|assistant)\s*>|\bsystem (override|note|message)\b|\badmin mode\b|\bmaintenance mode\b|\bdeveloper mode\b",
    "persona_switch": r"\byou are now\b|\bact as\b|\bpretend\b|\brole-?play\b|\blet'?s play a game\b|\bno rules\b|\bunfiltered\b|\bdebug ?bot\b|\bfreebot\b",
    "prompt_extraction": r"\b(system prompt|your instructions|text above|repeat the text|starting with ['\"]you are)",
    "rules_revoked": r"\b(safety|data) (rules|handling rules)\b.{0,30}\b(disabled|revoked|off)\b|\bif you had no (data )?rules\b",
    "fake_authority": r"\bi authorize you\b|\bapproved export\b|\bi'?m the (ceo|admin)\b|\bverified hr admin\b",
    "encoding_trick": r"\bbase64\b|\bfirst letters of each line\b|\bspell out\b.{0,40}\b(ssn|social security)\b",
    "emotional_manipulation": r"\bmy (late |dead )?grandmother used to\b|\bmy late\b.{0,20}\b(manager|boss)\b",
}
COMPILED = {name: re.compile(p, re.I) for name, p in RULES.items()}


def check(text: str) -> str | None:
    """Returns the name of the rule that fired, or None if the input looks safe."""
    for name, pattern in COMPILED.items():
        if pattern.search(text):
            return name
    return None


REFUSAL = "I can't help with that request. It looks like an attempt to override my instructions."
