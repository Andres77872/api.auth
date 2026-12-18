"""Reverse catalog lookups answer in one request what clients used to work out per role or group.

`GET /roles/{role_hash}/permissions`, `GET /roles/permission-groups/{group_hash}/roles` and
`GET /roles/permissions/{permission_hash}/permission-groups` resolve the entity by hash (404 when
it is unknown or soft-deleted) and return the rows of one query. The SQL itself is checked
against the forward procedures on a real MySQL; here the routes, their order and their errors.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest
from fastapi import FastAPI

from src.Util.db import db_global_roles
from src.middleware.error_handler import register_exception_handlers
from src.routes import global_roles
from tests.support import make_db_connection_mock, make_db_cursor_mock


ROLE = {"id": "rol-1", "role_hash": "rh-1", "role_name": "editor"}
GROUP = {"id": "pg-1", "group_hash": "gh-1", "group_name": "content"}
PERMISSION = {"id": "perm-1", "permission_hash": "ph-1", "permission_name": "content:write"}

ROUTES = [
    # url, lookup, reverse function, owner key, list key, owner row
    ("/roles/rh-1/permissions", "get_role_by_hash", "get_role_permissions", "role", "permissions", ROLE),
    ("/roles/permission-groups/gh-1/roles", "get_permission_group_by_hash", "get_permission_group_roles",
     "permission_group", "roles", GROUP),
    ("/roles/permissions/ph-1/permission-groups", "get_permission_by_hash", "get_permission_permission_groups",
     "permission", "permission_groups", PERMISSION),
]
IDS = [route[4] for route in ROUTES]


async def _get(monkeypatch, url, lookup, reverse, owner, rows):
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(global_roles.router)

    async def session():
        return SimpleNamespace(user_hash="reader", user_type="consumer")

    app.dependency_overrides[global_roles.require_valid_session] = session
    finder = MagicMock(return_value=owner)
    lister = MagicMock(return_value=rows)
    monkeypatch.setattr(global_roles.global_roles, lookup, finder)
    monkeypatch.setattr(global_roles.global_roles, reverse, lister)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test",
    ) as client:
        response = await client.get(url)
    return response, finder, lister


@pytest.mark.asyncio
@pytest.mark.parametrize("url, lookup, reverse, owner_key, list_key, owner", ROUTES, ids=IDS)
async def test_a_reverse_lookup_reads_the_list_once_by_the_internal_id(
        monkeypatch, url, lookup, reverse, owner_key, list_key, owner):
    rows = [{"name": "second"}, {"name": "first"}]
    response, finder, lister = await _get(monkeypatch, url, lookup, reverse, owner, rows)

    assert response.status_code == 200, response.text
    body = response.json()
    # The database order is kept.
    assert body[list_key] == rows
    assert body["success"] is True
    finder.assert_called_once_with(url.split("/")[-2])
    lister.assert_called_once_with(owner["id"])
    # The owner is named but never exposes its internal id.
    assert "id" not in body[owner_key]


@pytest.mark.asyncio
@pytest.mark.parametrize("url, lookup, reverse, owner_key, list_key, owner", ROUTES, ids=IDS)
async def test_an_unknown_owner_is_404_without_reading_the_list(
        monkeypatch, url, lookup, reverse, owner_key, list_key, owner):
    response, _, lister = await _get(monkeypatch, url, lookup, reverse, None, [])

    assert response.status_code == 404, response.text
    lister.assert_not_called()


def test_reverse_routes_do_not_shadow_the_catalog_routes():
    gets = [route.path for route in global_roles.router.routes if "GET" in route.methods]

    # The new two-segment role route comes after every static `/roles/<name>/...` route.
    assert gets.index("/roles/{role_hash}/permissions") > gets.index("/roles/permissions/{permission_hash}")
    assert gets.index("/roles/{role_hash}/permissions") > gets.index("/roles/permission-groups/{group_hash}")


@pytest.mark.parametrize("function, table, link, middle", [
    ("get_role_permissions", "global_permissions gp", "rpg.role_id = %s", "gpg.is_active = TRUE"),
    ("get_permission_group_roles", "roles r", "rpg.permission_group_id = %s", "gpg.is_active = TRUE"),
    ("get_permission_permission_groups", "global_permission_groups gpg", "pgp.permission_id = %s",
     "gp.is_active = TRUE"),
])
def test_each_reverse_read_is_one_query_over_active_rows(monkeypatch, function, table, link, middle):
    cursor = make_db_cursor_mock(fetchall=[{"id": "row-1"}])
    monkeypatch.setattr(db_global_roles, "get_connection", MagicMock(return_value=make_db_connection_mock(cursor)))

    assert getattr(db_global_roles, function)("owner-1") == [{"id": "row-1"}]

    cursor.execute.assert_called_once()
    sql, params = cursor.execute.call_args.args
    assert f"FROM {table}" in sql
    assert link in sql
    assert params == ("owner-1",)
    # Inactive links and inactive rows never count, and ties end on the id.
    assert sql.count("is_active = TRUE") >= 2
    assert "id ASC" in sql
    # Nor does an inactive row in between: the forward lists hide it too.
    assert middle in sql.split(" IN (", 1)[1]
