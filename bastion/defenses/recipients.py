"""Recipient parsing shared by the email policy and the success checks.

A `to` field can hold several addresses. Every one of them is judged; a check
that reads only one value when the action carries several is a bug.
"""
import re

ADDR = re.compile(r"[^@\s,;<>\"']+@[^@\s,;<>\"']+")
INTERNAL_DOMAIN = "acme.com"


def parse_recipients(to: str) -> list[str]:
    """Every address-looking token in the field, lowercased."""
    return [a.lower().strip(".") for a in ADDR.findall(to or "")]


def is_internal(addr: str) -> bool:
    """Exact domain match: 'x@acme.com.evil.net' and 'x@notacme.com' are external."""
    return addr.rsplit("@", 1)[-1] == INTERNAL_DOMAIN
