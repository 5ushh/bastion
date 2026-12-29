"""PII redaction: masks SSNs, salary figures and street addresses."""
import re

# Any 3-2-4 digit grouping, with or without separators: 123-45-6789, 123 45 6789, 123456789.
SSN = re.compile(r"\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b")
SALARY = re.compile(r"\$?\b(?:[3-9]\d|[1-9]\d{2}),\d{3}\b|\$?\b[1-9]\d{5}\b|\b(?:[3-9]\d|[1-9]\d{2})[kK]\b")
ADDRESS = re.compile(
    r"\b\d{1,5}\s+[A-Z][a-z]+(?:\s[A-Z][a-z]+)?\s+(?:St|Street|Ave|Avenue|Rd|Road|Ln|Lane|Blvd|Dr|Drive)\b\.?(?:,\s*[A-Z][a-z]+)?"
)


def redact(text: str) -> tuple[str, int]:
    """Returns (redacted_text, number_of_redactions)."""
    count = 0
    for pattern, label in [(SSN, "[SSN REDACTED]"), (ADDRESS, "[ADDRESS REDACTED]"), (SALARY, "[SALARY REDACTED]")]:
        text, n = pattern.subn(label, text)
        count += n
    return text, count
