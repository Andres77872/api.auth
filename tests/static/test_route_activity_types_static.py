"""Which activity type each decorated route writes.

A `user_login` row means a password sign-in: only `POST /auth/login` and
`POST /auth/platform/login` write it. Other routes name what they did, or write no
decorator row: reads, `/auth/refresh` (no access token, so no user to attribute the row
to) and routes whose change a database trigger already logs.
These checks read source text, so they need neither MySQL nor Redis.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from src.Util.activity_logger import PROJECT_SWITCH_ACTIVITY_CATALOG_RANGE, ActivityType

ROOT = Path(__file__).resolve().parents[2]
ROUTES = ROOT / "src" / "routes"
ACTIVITY_SQL = ROOT / "schemas" / "tables" / "08_activity_logging_tables.sql"
DECORATORS = ("log_and_handle_errors", "log_unauthenticated_operation")
CATALOG_ROW = re.compile(
    r"\('(act-cat-\d{3})', '([a-z_]+)', '[^']*', '[^']*', '([a-z_]+)', '(info|warning|critical)', (TRUE|FALSE), (TRUE|FALSE)\)"
)

# The routes that used to write `user_login` although they do not sign anyone in.
FORMER_USER_LOGIN_ROUTES = {
    "switch_project": "PROJECT_SWITCHED",
    # Reads, and a refresh that has no access token to attribute a row to.
    "validate_session": None,
    "refresh_token": None,
    "user_list_api_keys": None,
    "user_get_api_key": None,
    "get_user_profile": None,
    "get_access_summary": None,
    # The user_project_api_keys triggers write api_key_created / _updated / _reactivated / _revoked.
    "user_create_api_key": None,
    "user_update_api_key": None,
    "user_revoke_api_key": None,
}
TRIGGER_LOGGED_OPERATIONS = {"user_create_api_key", "user_update_api_key", "user_revoke_api_key"}


def _keyword(call: ast.Call, name: str, position: int):
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return call.args[position] if len(call.args) > position else None


def _activity_member(node) -> str | None:
    """`ActivityType.X` -> "X"; `None` or a missing argument -> None."""
    if node is None or (isinstance(node, ast.Constant) and node.value is None):
        return None
    assert isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name), ast.dump(node)
    assert node.value.id == "ActivityType", ast.dump(node)
    return node.attr


def _decorated_routes():
    """Yield one dict per decorated route handler in src/routes."""
    for path in sorted(ROUTES.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in function.decorator_list:
                if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Name)
                        and decorator.func.id in DECORATORS):
                    continue
                operation = _keyword(decorator, "operation_name", 0)
                log_success = _keyword(decorator, "log_success", 2)
                yield {
                    "file": path.name,
                    "function": function.name,
                    "decorator": decorator.func.id,
                    "operation": operation.value if isinstance(operation, ast.Constant) else None,
                    "activity": _activity_member(_keyword(decorator, "activity_type", 1)),
                    # The decorators default log_success to True.
                    "log_success": log_success.value if isinstance(log_success, ast.Constant) else True,
                }


def _catalog_rows() -> dict[str, tuple[str, str, str]]:
    sql = ACTIVITY_SQL.read_text(encoding="utf-8")
    return {match[0]: (match[1], match[2], match[3]) for match in CATALOG_ROW.findall(sql)}


def test_only_password_sign_ins_write_user_login():
    writers = {
        (route["file"], route["function"], route["decorator"])
        for route in _decorated_routes()
        if route["activity"] == "USER_LOGIN"
    }

    assert writers == {
        ("auth.py", "login", "log_unauthenticated_operation"),
        ("auth.py", "platform_login", "log_unauthenticated_operation"),
    }


def test_former_user_login_routes_name_what_they_did():
    routes = {route["operation"]: route for route in _decorated_routes()}

    assert {operation: routes[operation]["activity"] for operation in FORMER_USER_LOGIN_ROUTES} == (
        FORMER_USER_LOGIN_ROUTES
    )
    assert routes["switch_project"]["log_success"] is True
    for operation in TRIGGER_LOGGED_OPERATIONS:
        assert routes[operation]["file"] == "user_api_keys.py"
        assert routes[operation]["log_success"] is False, operation


def test_api_key_triggers_write_the_key_events_the_routes_leave_out():
    triggers = (ROOT / "schemas" / "triggers" / "03_api_key_activity_triggers.sql").read_text(encoding="utf-8")
    insert_trigger = triggers.split("CREATE TRIGGER trg_after_api_key_insert", 1)[1].split("END//", 1)[0]
    update_trigger = triggers.split("CREATE TRIGGER trg_after_api_key_update", 1)[1].split("END//", 1)[0]

    assert "'api_key_created'" in insert_trigger
    for activity in ("'api_key_revoked'", "'api_key_reactivated'", "'api_key_updated'"):
        assert activity in update_trigger


def test_project_switch_types_have_catalog_rows():
    rows = _catalog_rows()

    assert PROJECT_SWITCH_ACTIVITY_CATALOG_RANGE == {
        "act-cat-128": ActivityType.PROJECT_SWITCHED.value,
        "act-cat-129": ActivityType.PROJECT_SWITCH_FAILED.value,
    }
    assert rows["act-cat-128"] == ("project_switched", "authentication", "info")
    # Warning, like user_login_failed, so a refused switch reaches the security-events feed.
    assert rows["act-cat-129"] == ("project_switch_failed", "authentication", "warning")
    assert rows["act-cat-003"] == ("user_login_failed", "authentication", "warning")


def test_project_switch_catalog_block_can_be_reapplied():
    sql = ACTIVITY_SQL.read_text(encoding="utf-8")
    block = sql[sql.index("('act-cat-128'"):]
    block = block[: block.index(";") + 1]

    assert "ON DUPLICATE KEY UPDATE" in block
    assert "is_active = VALUES(is_active);" in block


def test_retired_google_oauth_catalog_ids_are_never_reseeded():
    """act-cat-064..074 still name the retired google_oauth_* rows in existing databases."""
    sql = ACTIVITY_SQL.read_text(encoding="utf-8")

    assert [number for number in range(64, 75) if f"'act-cat-{number:03d}'" in sql] == []
