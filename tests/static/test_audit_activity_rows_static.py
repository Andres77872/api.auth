"""What the audit and activity SQL writes, checked against the canonical files.

Fixes from the 17-12-2026 dashboard audit (AA-19):

* ``sp_update_api_response`` counted 3xx redirects as failures and wrote a duration computed
  from whole-second timestamps, so every duration was a multiple of 1000 ms.
* ``trg_after_user_insert`` and the ``/auth/register`` decorator both wrote ``user_registration``.
* ``trg_after_api_key_update`` compared with ``!=``, so a NULL description becoming a value,
  or a changed ``expires_at`` on an active key, left no row.

These checks read source text, so they need neither MySQL nor Redis. The behaviour itself is
exercised against MySQL in ``tests/integration/test_audit_activity_sql_real_db.py``.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _sql(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _procedure_body(sql: str, name: str) -> str:
    match = re.search(rf"CREATE PROCEDURE {name}\(.*?\nBEGIN\n(.*?)\nEND\$\$", sql, re.S)
    assert match, name
    return match.group(1)


def _trigger_body(sql: str, name: str) -> str:
    match = re.search(rf"CREATE TRIGGER {name}\b(.*?)END//", sql, re.S)
    assert match, name
    return match.group(1)


def _decorator_keywords(path: Path, function_name: str) -> dict[str, ast.AST]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == function_name:
            for decorator in node.decorator_list:
                if isinstance(decorator, ast.Call) and getattr(decorator.func, "id", "").startswith("log_"):
                    return {keyword.arg: keyword.value for keyword in decorator.keywords}
    raise AssertionError(f"no logging decorator on {function_name}")


def test_redirects_count_as_success_in_the_audit_log():
    body = _procedure_body(_sql("schemas/stored_procedures/07_sessions_analytics.sql"), "sp_update_api_response")

    assert "p_response_status >= 200 AND p_response_status < 400" in body
    assert "< 300" not in body


def test_the_response_procedure_leaves_the_duration_to_the_middleware():
    body = _procedure_body(_sql("schemas/stored_procedures/07_sessions_analytics.sql"), "sp_update_api_response")

    # The timestamps are DATETIME without fractions: any duration derived from them is a
    # whole number of seconds.
    assert "TIMESTAMPDIFF" not in body
    assert "duration_ms" not in body
    table = _sql("schemas/tables/02_create_tables.sql")
    audit_table = table[table.index("CREATE TABLE IF NOT EXISTS api_audit_log"):]
    audit_table = audit_table[: audit_table.index(") ENGINE")]
    assert "request_timestamp DATETIME NOT NULL" in audit_table
    assert "response_timestamp DATETIME," in audit_table


def test_every_new_account_gets_one_registration_row_from_the_trigger():
    body = _trigger_body(_sql("schemas/triggers/01_activity_logging_triggers.sql"), "trg_after_user_insert")

    assert "'user_registration'" in body
    # A self-registered account has no creator; it is its own actor, not "System".
    assert "COALESCE(NEW.created_by, NEW.id)" in body

    register = _decorator_keywords(ROOT / "src" / "routes" / "auth.py", "register")
    assert isinstance(register["activity_type"], ast.Constant) and register["activity_type"].value is None
    assert isinstance(register["log_success"], ast.Constant) and register["log_success"].value is False


def test_api_key_update_trigger_compares_nullable_columns_null_safely():
    body = _trigger_body(_sql("schemas/triggers/03_api_key_activity_triggers.sql"), "trg_after_api_key_update")
    updated = body[body.index("-- Key updated"):]
    condition = updated[updated.index("IF ("): updated.index("THEN")]

    assert "NOT (BINARY NEW.name <=> BINARY OLD.name)" in condition
    assert "NOT (BINARY NEW.description <=> BINARY OLD.description)" in condition
    assert "NOT (NEW.expires_at <=> OLD.expires_at)" in condition
    assert "!=" not in condition
    # last_used_at changes on every authenticated call; it must not produce a row.
    assert "last_used_at" not in condition
    assert "'old_expires_at', OLD.expires_at" in updated and "'new_expires_at', NEW.expires_at" in updated


def test_logout_route_declares_no_activity_the_decorator_cannot_write():
    logout = _decorator_keywords(ROOT / "src" / "routes" / "auth.py", "logout")

    # require_auth=False means the decorator never has a user to attribute a row to.
    assert isinstance(logout["require_auth"], ast.Constant) and logout["require_auth"].value is False
    assert isinstance(logout["activity_type"], ast.Constant) and logout["activity_type"].value is None
    source = (ROOT / "src" / "routes" / "auth.py").read_text(encoding="utf-8")
    handler = source[source.index("async def logout("):]
    handler = handler[: handler.index("\n@router.")]
    assert "_record_logout(request, live_family)" in handler


def test_schema_sync_reapplies_every_changed_sql_file():
    patch_files = re.search(r"PATCH_FILES = \((.*?)\n\)", _sql("scripts/schema_sync.py"), re.S).group(1)

    for relative in (
        "stored_procedures/07_sessions_analytics.sql",
        "triggers/01_activity_logging_triggers.sql",
        "triggers/03_api_key_activity_triggers.sql",
    ):
        assert f'"{relative}"' in patch_files, relative
