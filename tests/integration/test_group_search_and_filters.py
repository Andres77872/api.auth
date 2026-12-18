"""Group lists search by project, filter default groups, and list a project group's grantees.

`GET /admin/user-groups`, `GET /admin/project-groups` and
`GET /admin/project-groups/{group_hash}/user-groups` hand their query parameters to
`scoped_group_page`, whose SQL is pinned in tests/unit/test_group_page_query.py. These tests pin
the routes: what reaches the query, the 400 for a bad filter, the items and pagination of the
reverse lookup, and who may read it.
"""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.Util.db import db_project_groups
from tests.integration.admin_scope_support import (
    ADMIN, AUTH, PROJECT_A, PROJECT_B, ROOT, directory, router_client, session_for,
)
from tests.support import make_db_connection_mock, make_db_cursor_mock

pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

UG = "src.routes.admin_user_groups"
PG = "src.routes.admin_project_groups"
GRANTED = datetime(2026, 12, 1, 12, 30, tzinfo=timezone.utc)


def _group(group_id, name, description=None):
    return SimpleNamespace(
        id=group_id, group_hash=f"GH-{group_id}", group_name=name, group_description=description,
        member_count=0, created_at=datetime(2026, 11, 1, tzinfo=timezone.utc), updated_at=None,
    )


SHARED = _group("pg-1", "shared")
ADMINS_A = _group("ug-1", f"admin_{PROJECT_A.id}", "Project administrators")
SUPPORT = _group("ug-2", "support", "Support desk")
NAMED_A = {
    "project_hash": PROJECT_A.project_hash,
    "project_name": PROJECT_A.project_name,
    "project_description": PROJECT_A.project_description,
}
REVERSE = f"/admin/project-groups/{SHARED.group_hash}/user-groups"


def _project_lookup():
    """Answer the one query that names each group's project: ADMINS_A belongs to project A."""
    rows = [{"group_id": ADMINS_A.id, "project_id": PROJECT_A.id, **NAMED_A, "default_role": "admin"}]
    connection = make_db_connection_mock(make_db_cursor_mock(fetchone=(1,), fetchall=rows))
    return ("src.Util.db_config.get_connection", MagicMock(return_value=connection))


@pytest.mark.asyncio
async def test_user_group_list_hands_search_sort_and_default_filter_to_the_query():
    page = MagicMock(return_value=([SUPPORT], 7))
    extra = [(f"{UG}.scoped_group_page", page), (f"{UG}.user_group_member_counts", MagicMock(return_value={}))]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(UG) as client:
            response = await client.get("/admin/user-groups", headers=AUTH, params={
                "search": "Project A · admin", "sort_by": "name", "sort_order": "desc",
                "default_groups": "exclude", "limit": 1, "offset": 5,
            })

    assert response.status_code == 200, response.text
    kind, scope, *rest = page.call_args.args
    assert (kind, scope.is_root, *rest) == ("user", True, 1, 5, "name", "desc", "Project A · admin")
    assert page.call_args.kwargs == {"default_groups": "exclude"}
    assert response.json()["pagination"] == {"limit": 1, "offset": 5, "total": 7, "has_more": True}


@pytest.mark.asyncio
async def test_project_group_list_defaults_to_every_group_by_stored_name():
    page = MagicMock(return_value=([SHARED], 1))
    extra = [(f"{PG}.scoped_group_page", page), (f"{PG}.project_group_project_counts", MagicMock(return_value={}))]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PG) as client:
            response = await client.get("/admin/project-groups", headers=AUTH)

    assert response.status_code == 200, response.text
    kind, _scope, *rest = page.call_args.args
    assert (kind, *rest) == ("project", 50, 0, "group_name", "ASC", None)
    assert page.call_args.kwargs == {"default_groups": "include"}
    assert response.json()["pagination"]["has_more"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/admin/user-groups", "/admin/project-groups", REVERSE])
@pytest.mark.parametrize("params", [{"default_groups": "all"}, {"search": "x" * 201}])
async def test_bad_list_filters_are_refused_before_any_query(path, params):
    user_page, project_page = MagicMock(), MagicMock()
    extra = [(f"{UG}.scoped_group_page", user_page), (f"{PG}.scoped_group_page", project_page)]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(UG, PG) as client:
            response = await client.get(path, headers=AUTH, params=params)

    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "VAL_3001"
    user_page.assert_not_called()
    project_page.assert_not_called()


@pytest.mark.asyncio
async def test_a_project_group_lists_the_user_groups_granted_it():
    page = MagicMock(return_value=([ADMINS_A, SUPPORT], 3))
    grant_times = MagicMock(return_value={ADMINS_A.id: GRANTED})
    member_counts = MagicMock(return_value={ADMINS_A.id: 1})
    extra = [
        (f"{PG}.get_project_group_by_hash", MagicMock(return_value=SHARED)),
        (f"{PG}.scoped_group_page", page),
        (f"{PG}.user_group_member_counts", member_counts),
        (f"{PG}.get_user_group_grant_times", grant_times),
        _project_lookup(),
    ]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PG) as client:
            response = await client.get(REVERSE, headers=AUTH, params={
                "limit": 2, "search": "project a", "sort_by": "name", "default_groups": "only",
            })

    assert response.status_code == 200, response.text
    kind, _scope, *rest = page.call_args.args
    assert (kind, *rest) == ("user", 2, 0, "name", "asc", "project a")
    assert page.call_args.kwargs == {"default_groups": "only", "granted_project_group_id": SHARED.id}
    grant_times.assert_called_once_with(SHARED.id, [ADMINS_A.id, SUPPORT.id])
    # One count query for the page, with the caller's scope
    (group_ids, scope), _ = member_counts.call_args
    assert member_counts.call_count == 1 and group_ids == [ADMINS_A.id, SUPPORT.id] and scope.is_root

    body = response.json()
    admins, support = body["user_groups"]
    assert admins["group_hash"] == ADMINS_A.group_hash
    assert admins["description"] == "Project administrators"
    assert admins["member_count"] == 1
    assert admins["granted_at"].startswith("2026-12-01T12:30")
    assert admins["scope_project"] == NAMED_A
    assert admins["default_role"] == "admin"
    assert support["member_count"] == 0
    assert support["granted_at"] is None
    assert support["scope_project"] is None
    assert body["pagination"] == {"limit": 2, "offset": 0, "total": 3, "has_more": True}


@pytest.mark.asyncio
async def test_an_unknown_project_group_has_no_user_groups_to_list():
    page = MagicMock()
    extra = [(f"{PG}.get_project_group_by_hash", MagicMock(return_value=None)), (f"{PG}.scoped_group_page", page)]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PG) as client:
            response = await client.get(REVERSE, headers=AUTH)

    assert response.status_code == 404, response.text
    page.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("footprint, status", [
    ({PROJECT_A.id}, 200),
    ({PROJECT_A.id, PROJECT_B.id}, 403),
])
async def test_admins_list_grantees_only_of_project_groups_inside_their_scope(footprint, status):
    page = MagicMock(return_value=([], 0))
    extra = [
        (f"{PG}.get_project_group_by_hash", MagicMock(return_value=SHARED)),
        (f"{PG}.scoped_group_page", page),
        (f"{PG}.get_user_group_grant_times", MagicMock(return_value={})),
        ("src.Util.admin_group_scope.group_project_ids", MagicMock(return_value=frozenset(footprint))),
    ]
    with directory(session_for(ADMIN), extra=extra):
        async with router_client(PG) as client:
            response = await client.get(REVERSE, headers=AUTH)

    assert response.status_code == status, response.text
    if status == 200:
        _kind, scope, *_ = page.call_args.args
        # The admin's own scope reaches the query, which hides groups reaching other projects.
        assert (scope.is_root, scope.project_ids) == (False, frozenset({PROJECT_A.id}))
        assert page.call_args.kwargs["granted_project_group_id"] == SHARED.id
    else:
        page.assert_not_called()


def test_grant_times_come_from_active_grants_in_one_query():
    cursor = make_db_cursor_mock(fetchall=[("ug-1", GRANTED)])
    with patch.object(db_project_groups, "get_connection", return_value=make_db_connection_mock(cursor)):
        found = db_project_groups.get_user_group_grant_times("pg-1", ["ug-1", "ug-2", "ug-1", None])

    assert found == {"ug-1": GRANTED}
    sql, params = cursor.execute.call_args.args
    assert "project_group_id = %s AND is_active = 1 AND user_group_id IN %s" in sql
    assert params == ("pg-1", ("ug-1", "ug-2"))


def test_grant_times_of_no_groups_need_no_query():
    connect = MagicMock()
    with patch.object(db_project_groups, "get_connection", connect):
        assert db_project_groups.get_user_group_grant_times("pg-1", []) == {}

    connect.assert_not_called()
