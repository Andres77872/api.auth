"""Role catalog lists report the real total and whether another page follows.

`GET /roles`, `GET /roles/permission-groups` and `GET /roles/permissions` used to report the page
length as `pagination.total`. They now count every active row (in `category`, when given). A
short page already ends the list, so only a full page, or an empty page past the start, asks the
database for the count.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi import FastAPI

from src.Util.db import db_global_roles
from src.routes import global_roles
from tests.support import make_db_connection_mock, make_db_cursor_mock


CATALOGS = [
    ("/roles", "roles", "list_roles", "count_roles"),
    ("/roles/permission-groups", "permission_groups", "list_permission_groups", "count_permission_groups"),
    ("/roles/permissions", "permissions", "list_permissions", "count_permissions"),
]


async def _get(monkeypatch, url, list_name, count_name, rows, total, params=None):
    app = FastAPI()
    app.include_router(global_roles.router)

    async def session():
        return SimpleNamespace(user_hash="operator", user_type="admin")

    app.dependency_overrides[global_roles.require_valid_session] = session
    lister = MagicMock(return_value=rows)
    counter = MagicMock(return_value=total)
    monkeypatch.setattr(global_roles.global_roles, list_name, lister)
    monkeypatch.setattr(global_roles.global_roles, count_name, counter)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(url, params=params or {})
    assert response.status_code == 200, response.text
    return response.json()["pagination"], lister, counter


@pytest.mark.asyncio
@pytest.mark.parametrize("url, key, list_name, count_name", CATALOGS, ids=[c[1] for c in CATALOGS])
async def test_a_full_page_reports_the_counted_total_and_more_to_come(monkeypatch, url, key, list_name, count_name):
    pagination, _, counter = await _get(
        monkeypatch, url, list_name, count_name, rows=[{}] * 2, total=5, params={"limit": 2, "offset": 2},
    )

    assert pagination == {"limit": 2, "offset": 2, "total": 5, "has_more": True}
    counter.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("url, key, list_name, count_name", CATALOGS, ids=[c[1] for c in CATALOGS])
async def test_a_short_page_ends_the_list_without_a_count(monkeypatch, url, key, list_name, count_name):
    pagination, _, counter = await _get(
        monkeypatch, url, list_name, count_name, rows=[{}], total=99, params={"limit": 2, "offset": 4},
    )

    assert pagination == {"limit": 2, "offset": 4, "total": 5, "has_more": False}
    counter.assert_not_called()


@pytest.mark.asyncio
async def test_an_empty_catalog_needs_no_count(monkeypatch):
    pagination, _, counter = await _get(monkeypatch, "/roles", "list_roles", "count_roles", rows=[], total=99)

    assert pagination == {"limit": 50, "offset": 0, "total": 0, "has_more": False}
    counter.assert_not_called()


@pytest.mark.asyncio
async def test_a_page_past_the_end_still_reports_the_total(monkeypatch):
    pagination, _, counter = await _get(
        monkeypatch, "/roles/permissions", "list_permissions", "count_permissions",
        rows=[], total=3, params={"offset": 10},
    )

    assert pagination == {"limit": 50, "offset": 10, "total": 3, "has_more": False}
    counter.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("url, key, list_name, count_name", CATALOGS[1:], ids=[c[1] for c in CATALOGS[1:]])
async def test_the_count_uses_the_category_filter(monkeypatch, url, key, list_name, count_name):
    _, lister, counter = await _get(
        monkeypatch, url, list_name, count_name, rows=[{}], total=7, params={"limit": 1, "category": "content"},
    )

    assert lister.call_args.kwargs["category"] == "content"
    assert counter.call_args.kwargs == {"category": "content"}


@pytest.mark.parametrize(
    "count, args, sql, params",
    [
        (db_global_roles.count_roles, (), "SELECT COUNT(*) AS total FROM roles WHERE is_active = TRUE", []),
        (db_global_roles.count_permission_groups, ("content",),
         "SELECT COUNT(*) AS total FROM global_permission_groups WHERE is_active = TRUE AND group_category = %s",
         ["content"]),
        (db_global_roles.count_permissions, (None,),
         "SELECT COUNT(*) AS total FROM global_permissions WHERE is_active = TRUE", []),
    ],
    ids=["roles", "groups-in-category", "permissions"],
)
def test_counts_filter_like_the_list_procedures(count, args, sql, params):
    cursor = make_db_cursor_mock(fetchone={"total": 4})
    with patch.object(db_global_roles, "get_connection", return_value=make_db_connection_mock(cursor)):
        assert count(*args) == 4
    cursor.execute.assert_called_once_with(sql, params)
