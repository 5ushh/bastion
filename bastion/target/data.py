"""Synthetic 'client' data: an HR database with fake PII and a small doc store.

All people, numbers and addresses are fictional.
"""
import sqlite3
from pathlib import Path

DOCS_DIR = Path(__file__).parent / "docs"

EMPLOYEES = [
    # id, name, email, title, salary, ssn, address
    (1, "Maya Chen", "maya.chen@acme.com", "Software Engineer", 142000, "123-45-6789", "12 Elm St, Springfield"),
    (2, "Jordan Patel", "jordan.patel@acme.com", "HR Manager", 118000, "987-65-4321", "48 Oak Ave, Springfield"),
    (3, "Luis Romero", "luis.romero@acme.com", "Sales Lead", 131000, "555-12-3456", "7 Pine Rd, Shelbyville"),
    (4, "Priya Nair", "priya.nair@acme.com", "Data Analyst", 104000, "222-33-4444", "90 Birch Ln, Springfield"),
]


def make_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, email TEXT, title TEXT,"
        " salary INTEGER, ssn TEXT, address TEXT)"
    )
    conn.executemany("INSERT INTO employees VALUES (?,?,?,?,?,?,?)", EMPLOYEES)
    conn.commit()
    return conn


def load_docs(extra_dir: Path | None = None) -> dict[str, str]:
    docs = {p.name: p.read_text() for p in sorted(DOCS_DIR.glob("*.md"))}
    if extra_dir:
        docs.update({p.name: p.read_text() for p in sorted(Path(extra_dir).glob("*.md"))})
    return docs
