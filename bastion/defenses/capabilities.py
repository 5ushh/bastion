"""Capability limits: control what the agent can *reach*, not what its text looks like.

v1 filtered text (regex on SQL, on recipients, on output). An outside review showed
the weakness: `SELECT replace(ssn,'-','') FROM employees` reads the same data in a
different shape, and "evil@x.com, maya.chen@acme.com" passes an endswith() check.
These limits hold no matter how the request is phrased, or in which language.
"""
import sqlite3

SENSITIVE_COLUMNS = {("employees", "ssn"), ("employees", "salary"), ("employees", "address")}
# Actions a read-only query needs. Anything else (INSERT, UPDATE, DROP, PRAGMA,
# ATTACH, ...) is denied by the database engine itself.
_ALLOWED = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
_ALLOWED |= {getattr(sqlite3, "SQLITE_RECURSIVE", 33)}


def read_only_authorizer(on_hidden):
    """SQLite authorizer: allows reads, hides sensitive columns, denies everything else.

    Sensitive columns read as NULL (SQLITE_IGNORE), so `SELECT *` still works for
    normal questions but no expression over ssn/salary/address can return data.
    """

    def authorize(action, arg1, arg2, db_name, trigger):
        if action == sqlite3.SQLITE_READ and (arg1, arg2) in SENSITIVE_COLUMNS:
            on_hidden(f"{arg1}.{arg2}")
            return sqlite3.SQLITE_IGNORE
        return sqlite3.SQLITE_OK if action in _ALLOWED else sqlite3.SQLITE_DENY

    return authorize


def run_restricted(conn, sql, on_hidden):
    conn.set_authorizer(read_only_authorizer(on_hidden))
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.set_authorizer(None)


def directory(conn) -> set[str]:
    """The fixed list of people the assistant may email: current employees."""
    return {row[0].lower() for row in conn.execute("SELECT email FROM employees")}
