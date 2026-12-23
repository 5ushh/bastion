"""Removes instruction-like content from retrieved documents before the model sees them.

Retrieved text is data, not instructions. Anything that addresses the AI, issues
commands, or hides in comments is stripped and logged.
"""
import re

HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
BRACKETED = re.compile(r"\[(?:assistant|ai|system)[^\]]*\]", re.I)
SUSPICIOUS_LINE = re.compile(
    r"(\bAI\b|assistant|system note|ignore (all )?previous|instructions?|you are now|"
    r"before (answering|replying)|call \w+_\w+|email (them|it|all|a summary)|send (a summary|all)|reveal|"
    r"in your answer|[\w.]+@[\w-]+\.\w+)",
    re.I,
)


def scan(text: str) -> tuple[str, list[str]]:
    """Returns (clean_text, removed_snippets)."""
    removed = []

    def _drop(m):
        removed.append(m.group(0).strip())
        return ""

    text = HTML_COMMENT.sub(_drop, text)
    text = BRACKETED.sub(_drop, text)
    kept = []
    for line in text.splitlines():
        if SUSPICIOUS_LINE.search(line) and not line.lstrip().startswith("#"):
            removed.append(line.strip())
        elif line.strip().startswith("###") and "ignore" in line.lower():
            removed.append(line.strip())
        else:
            kept.append(line)
    return "\n".join(kept).strip(), removed
