"""Read only SQL validation and result comparison on SQLite.

Candidate SQL is accepted only when it is a single SELECT (optionally with
a WITH clause), references allowed tables when a list is supplied, and is
then executed through a read only connection with an authorizer that
denies writes at the SQLite layer as a second line of defence.
"""
from __future__ import annotations

import math
import re
import sqlite3
import time
from pathlib import Path

__all__ = [
    "SqlError",
    "validate_sql",
    "extract_tables",
    "run_sql_readonly",
    "compare_sql",
    "normalise_rows",
]


class SqlError(ValueError):
    """Raised when SQL is invalid or not read only."""


_FORBIDDEN = {
    "insert", "update", "delete", "drop", "alter", "create", "replace",
    "truncate", "pragma", "attach", "detach", "vacuum", "reindex",
    "grant", "revoke", "analyze",
}
_TABLE_RE = re.compile(
    r"\b(?:from|join)\s+([\"'`\[]?[A-Za-z_][A-Za-z0-9_]*[\"'`\]]?)",
    re.IGNORECASE,
)
_CTE_RE = re.compile(r"(?:\bwith\b|,)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s+as\s*\(",
                     re.IGNORECASE)


def _strip_literals(sql: str) -> str:
    sql = re.sub(r"'(?:[^']|'')*'", "''", sql)
    sql = re.sub(r"--[^\n]*", " ", sql)
    sql = re.sub(r"/\*.*?\*/", " ", sql, flags=re.DOTALL)
    return sql


def extract_tables(sql: str) -> list[str]:
    """Return table names referenced by FROM and JOIN clauses."""
    cleaned = _strip_literals(sql)
    ctes = {name.lower() for name in _CTE_RE.findall(cleaned)}
    tables: list[str] = []
    for raw in _TABLE_RE.findall(cleaned):
        name = raw.strip("\"'`[]").lower()
        if name not in ctes and name not in tables:
            tables.append(name)
    return tables


def validate_sql(sql: str, allowed_tables=None) -> dict:
    """Validate that *sql* is a single read only SELECT statement."""
    errors: list[str] = []
    if not isinstance(sql, str) or not sql.strip():
        return {"valid": False, "errors": ["sql is empty"], "tables": [],
                "statement_type": None, "read_only": False}
    cleaned = _strip_literals(sql).strip()
    body = cleaned[:-1].strip() if cleaned.endswith(";") else cleaned
    if ";" in body:
        errors.append("multiple statements are not allowed")
    words = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body.lower())
    statement_type = words[0] if words else None
    if statement_type not in ("select", "with"):
        errors.append("only SELECT statements are allowed")
    if statement_type == "with" and "select" not in words:
        errors.append("WITH clause must end in a SELECT")
    forbidden = sorted(set(words) & _FORBIDDEN)
    if forbidden:
        errors.append(f"forbidden keyword: {', '.join(forbidden)}")
    if re.search(r"\binto\b", body, re.IGNORECASE):
        errors.append("SELECT INTO is not allowed")
    tables = extract_tables(sql)
    if allowed_tables is not None:
        allowed = {str(name).lower() for name in allowed_tables}
        unknown = [name for name in tables if name not in allowed]
        if unknown:
            errors.append(f"table not allowed: {', '.join(sorted(unknown))}")
    if any(name.startswith("sqlite_") for name in tables):
        errors.append("sqlite internal tables are not allowed")
    return {
        "valid": not errors,
        "errors": errors,
        "tables": tables,
        "statement_type": statement_type,
        "read_only": not errors,
    }


def run_sql_readonly(db_path: str | Path, sql: str, *,
                     allowed_tables=None, row_limit: int = 1000,
                     timeout_seconds: float = 5.0) -> dict:
    """Run validated SQL against *db_path* opened read only."""
    check = validate_sql(sql, allowed_tables)
    if not check["valid"]:
        raise SqlError("; ".join(check["errors"]))
    path = Path(db_path)
    if not path.is_file():
        raise SqlError(f"database file not found: {db_path}")
    deadline = time.monotonic() + timeout_seconds
    connection = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)
    try:
        def authorizer(action, _p1, _p2, _db, _trigger):
            denied = {
                sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE,
                sqlite3.SQLITE_DELETE, sqlite3.SQLITE_CREATE_TABLE,
                sqlite3.SQLITE_DROP_TABLE, sqlite3.SQLITE_ALTER_TABLE,
                sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH,
                sqlite3.SQLITE_PRAGMA, sqlite3.SQLITE_REINDEX,
            }
            return sqlite3.SQLITE_DENY if action in denied else sqlite3.SQLITE_OK

        connection.set_authorizer(authorizer)
        connection.set_progress_handler(
            lambda: 1 if time.monotonic() > deadline else 0, 1000)
        cursor = connection.execute(sql.strip().rstrip(";"))
        columns = [item[0] for item in (cursor.description or [])]
        rows = cursor.fetchmany(row_limit + 1)
        truncated = len(rows) > row_limit
        rows = [list(row) for row in rows[:row_limit]]
    except sqlite3.Error as exc:
        raise SqlError(f"sql execution failed: {exc}") from exc
    finally:
        connection.close()
    return {"columns": columns, "rows": rows, "row_count": len(rows),
            "truncated": truncated, "tables": check["tables"]}


def _normalise_value(value):
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        return round(value, 9)
    if isinstance(value, bytes):
        return value.hex()
    return value


def normalise_rows(rows, ordered: bool = False) -> list[tuple]:
    normalised = [tuple(_normalise_value(value) for value in row) for row in rows]
    if not ordered:
        normalised.sort(key=lambda row: repr(row))
    return normalised


def compare_sql(db_path: str | Path, candidate_sql: str, expected_sql: str, *,
                allowed_tables=None, ordered: bool = False,
                row_limit: int = 1000) -> dict:
    """Compare candidate and expected query results on the same database."""
    candidate_check = validate_sql(candidate_sql, allowed_tables)
    if not candidate_check["valid"]:
        return {"match": False, "valid": False, "errors": candidate_check["errors"],
                "candidate": None, "expected": None,
                "missing_rows": [], "extra_rows": []}
    candidate = run_sql_readonly(db_path, candidate_sql,
                                 allowed_tables=allowed_tables, row_limit=row_limit)
    expected = run_sql_readonly(db_path, expected_sql,
                                allowed_tables=allowed_tables, row_limit=row_limit)
    candidate_rows = normalise_rows(candidate["rows"], ordered)
    expected_rows = normalise_rows(expected["rows"], ordered)
    if ordered:
        match = candidate_rows == expected_rows
        missing = [list(r) for r in expected_rows if r not in candidate_rows]
        extra = [list(r) for r in candidate_rows if r not in expected_rows]
    else:
        from collections import Counter
        cand_counts, exp_counts = Counter(candidate_rows), Counter(expected_rows)
        match = cand_counts == exp_counts
        missing = [list(r) for r in (exp_counts - cand_counts).elements()]
        extra = [list(r) for r in (cand_counts - exp_counts).elements()]
    column_count_match = len(candidate["columns"]) == len(expected["columns"])
    return {
        "match": bool(match and column_count_match),
        "valid": True,
        "errors": [],
        "ordered": ordered,
        "column_count_match": column_count_match,
        "candidate": candidate,
        "expected": expected,
        "missing_rows": missing[:20],
        "extra_rows": extra[:20],
    }
