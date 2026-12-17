"""Billing SQL must read the group-access view in the one form MySQL can filter by user.

`v_user_billing_group_access` is a UNION with GROUP BY, so MySQL builds it as a temporary
table. It applies the caller's filter inside the view, and so reaches one user's rows by
index, only for a plain `SELECT` filtered by parameters or local variables. Inside
`IF EXISTS (...)`, or filtered by `NEW.column` in a trigger, it builds the view for every
user; and `IF EXISTS` is a locking read, so it also kept a shared lock on every row of
`users` until the write ended.

The behaviour itself is tested against MySQL in
tests/integration/test_billing_group_access_check_real_db.py, which the host batches skip.
This file keeps the two forms out of the SQL without a database.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.static

ROOT = Path(__file__).resolve().parents[2]
VIEW = "v_user_billing_group_access"
PROCEDURES = ROOT / "schemas" / "stored_procedures" / "17_billing_provider_facts.sql"
TRIGGERS = ROOT / "schemas" / "triggers" / "07_billing_provider_facts_triggers.sql"


def _sql(path: Path) -> str:
    # Drop comments so they cannot satisfy or break the checks below.
    return re.sub(r"--[^\n]*", "", path.read_text(encoding="utf-8"))


def _reads(sql: str) -> list[int]:
    return [match.start() for match in re.finditer(rf"\b{VIEW}\b", sql)]


def _enclosing_call(sql: str, position: int) -> str | None:
    """The word before the innermost parenthesis open at `position`, within its statement."""

    depth = 0
    for index in range(position - 1, -1, -1):
        char = sql[index]
        if char == ";":
            return None
        if char == ")":
            depth += 1
        elif char == "(":
            if depth == 0:
                words = re.findall(r"\w+", sql[max(0, index - 40):index])
                return words[-1].upper() if words else ""
            depth -= 1
    return None


def _statement_tail(sql: str, position: int) -> str:
    end = sql.find(";", position)
    return sql[position:end if end != -1 else len(sql)]


@pytest.mark.parametrize("path", [PROCEDURES, TRIGGERS], ids=lambda path: path.name)
def test_the_access_view_is_never_read_inside_exists(path):
    sql = _sql(path)

    inside = [sql[max(0, at - 60):at + len(VIEW)] for at in _reads(sql) if _enclosing_call(sql, at) == "EXISTS"]

    assert not inside, f"{VIEW} read inside EXISTS in {path.name}: {inside}"


@pytest.mark.parametrize("path", [PROCEDURES, TRIGGERS], ids=lambda path: path.name)
def test_the_access_view_is_never_filtered_by_a_trigger_column(path):
    sql = _sql(path)

    by_column = [_statement_tail(sql, at) for at in _reads(sql) if re.search(r"\bNEW\.", _statement_tail(sql, at))]

    assert not by_column, f"{VIEW} filtered by NEW.column in {path.name}: {by_column}"


def test_the_three_access_checks_read_the_view_with_select_into():
    into = rf"SELECT\s+COUNT\(\*\)\s+INTO\s+v_group_access\s+FROM\s+{VIEW}\b"

    assert len(re.findall(into, _sql(TRIGGERS))) == 2  # a Checkout intent and a new customer
    assert len(re.findall(into, _sql(PROCEDURES))) == 1  # a purchase with no Checkout intent
