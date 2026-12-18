"""Project routes: a project-scoped admin only administers its assigned projects.

Every admin session carries the ``admin`` permission, so a guard that only checks that
name lets an admin assigned to project A read and write project B. Root still reaches
every project; a consumer holding ``admin`` through a global role gets no admin scope.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.Util.text_search import search_words
from tests.integration.admin_scope_support import (
    ADMIN, AUTH, CONSUMER_ADMIN, PROJECT_A, PROJECT_B, ROOT, directory, router_client, session_for,
)


pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

PROJECTS = "src.routes.projects"


def _project_page(project_ids, limit, offset, sort_by, sort_order, search):
    """`project_page` over projects A and B: visibility, search words and slicing."""
    visible = None if project_ids is None else {str(project_id) for project_id in project_ids}
    rows = [
        project for project in (PROJECT_A, PROJECT_B)
        if (visible is None or project.id in visible) and all(
            any(word in value.lower() for value in (project.project_name, project.project_description,
                                                     project.project_hash))
            for word in search_words(search)
        )
    ]
    return rows[offset:offset + limit], len(rows)


def _project_seams(**overrides):
    seams = {
        "project_page": MagicMock(side_effect=_project_page),
        "create_project": MagicMock(return_value=PROJECT_B),
        "update_project": MagicMock(side_effect=lambda project_id, **kw: PROJECT_A if project_id == PROJECT_A.id else PROJECT_B),
        "delete_project": MagicMock(return_value=True),
        "get_project_stats": MagicMock(return_value={}),
        "get_user_groups_for_user": MagicMock(return_value=[]),
        "get_project_groups_for_project": MagicMock(return_value=[]),
        "get_project_members_page": MagicMock(return_value=([], 0)),
        "get_user_groups_for_project": MagicMock(return_value=[]),
        "get_recent_activity": MagicMock(return_value=[]),
        "count_activity_logs": MagicMock(return_value=0),
    }
    seams.update(overrides)
    return seams, [(f"{PROJECTS}.{name}", mock) for name, mock in seams.items()]


@pytest.mark.asyncio
async def test_admin_project_list_only_shows_assigned_projects():
    seams, extra = _project_seams()
    with directory(session_for(ADMIN), extra=extra):
        async with router_client(PROJECTS) as client:
            listed = await client.get("/projects", headers=AUTH)
            searched = await client.get("/projects", params={"search": "Project"}, headers=AUTH)

    assert listed.status_code == 200, listed.text
    assert [p["project_hash"] for p in listed.json()["projects"]] == [PROJECT_A.project_hash]
    assert listed.json()["user_access_level"] == "admin"
    assert listed.json()["pagination"]["total"] == 1
    assert [p["project_hash"] for p in searched.json()["projects"]] == [PROJECT_A.project_hash]
    assert {call.args[0] for call in seams["project_page"].call_args_list} == {frozenset({PROJECT_A.id})}


@pytest.mark.asyncio
async def test_root_project_list_still_sees_every_project():
    seams, extra = _project_seams()
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PROJECTS) as client:
            listed = await client.get("/projects", headers=AUTH)

    assert listed.status_code == 200, listed.text
    assert {p["project_hash"] for p in listed.json()["projects"]} == {PROJECT_A.project_hash, PROJECT_B.project_hash}
    assert seams["project_page"].call_args.args[0] is None


async def _list(caller, *queries):
    seams, extra = _project_seams()
    with directory(session_for(caller), extra=extra):
        async with router_client(PROJECTS) as client:
            responses = [await client.get("/projects", params=params, headers=AUTH) for params in queries]
    return seams["project_page"], responses


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "caller, params, sort",
    [
        (ROOT, {}, ("created_at", "desc")),
        (ROOT, {"search": "   "}, ("created_at", "desc")),
        (ROOT, {"search": "project"}, ("name", "asc")),
        (ADMIN, {}, ("name", "asc")),
        (CONSUMER_ADMIN, {}, ("name", "asc")),
        (ROOT, {"sort_by": "name"}, ("name", "asc")),
        (ADMIN, {"sort_by": "created_at"}, ("created_at", "desc")),
        (ROOT, {"sort_by": "name", "sort_order": "DESC"}, ("name", "DESC")),
        (ROOT, {"sort_order": "asc"}, ("created_at", "asc")),
    ],
    ids=["root", "root-blank-search", "root-search", "admin", "consumer", "explicit-name",
         "explicit-created", "explicit-order", "root-order-only"],
)
async def test_project_list_order_defaults_keep_the_previous_orders(caller, params, sort):
    """Without `sort_by`, root lists newest first unless searching; everyone else by name."""
    page, [response] = await _list(caller, params)

    assert response.status_code == 200, response.text
    assert page.call_args.args[3:5] == sort


@pytest.mark.asyncio
async def test_project_list_totals_count_every_match_and_has_more_follows_the_offset():
    page, (first, second, searched) = await _list(
        ROOT, {"limit": 1}, {"limit": 1, "offset": 1}, {"search": "foreign project"},
    )

    assert first.json()["pagination"] == {"limit": 1, "offset": 0, "total": 2, "has_more": True}
    assert second.json()["pagination"] == {"limit": 1, "offset": 1, "total": 2, "has_more": False}
    assert [p["project_hash"] for p in searched.json()["projects"]] == [PROJECT_B.project_hash]
    assert searched.json()["pagination"]["total"] == 1
    assert page.call_args_list[1].args[1:3] == (1, 1)


@pytest.mark.asyncio
async def test_consumers_can_search_their_projects():
    _, [response] = await _list(CONSUMER_ADMIN, {"search": "foreign"})

    assert response.status_code == 200, response.text
    assert response.json()["projects"] == []
    assert response.json()["pagination"]["total"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params",
    [{"sort_by": "project_name"}, {"search": "x" * 201}, {"limit": 501}, {"limit": 0}],
    ids=["unknown-sort", "long-search", "limit-over-500", "limit-zero"],
)
async def test_project_list_rejects_bad_parameters(params):
    page, [response] = await _list(ROOT, params)

    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "VAL_3001"
    page.assert_not_called()


@pytest.mark.asyncio
async def test_consumer_with_admin_permission_gets_the_group_access_view():
    seams, extra = _project_seams()
    with directory(session_for(CONSUMER_ADMIN), extra=extra):
        async with router_client(PROJECTS) as client:
            listed = await client.get("/projects", headers=AUTH)

    assert listed.status_code == 200, listed.text
    body = listed.json()
    assert body["user_access_level"] == "user"
    assert [p["project_hash"] for p in body["projects"]] == [PROJECT_A.project_hash]
    assert body["projects"][0]["access_level"] == "group_access"
    assert seams["project_page"].call_args.args[0] == [PROJECT_A.id]


@pytest.mark.asyncio
@pytest.mark.parametrize("caller", [ADMIN, CONSUMER_ADMIN], ids=["admin", "consumer-with-admin"])
async def test_only_root_creates_projects(caller):
    seams, extra = _project_seams()
    with directory(session_for(caller), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await client.post("/projects", headers=AUTH, data={"project_name": "New"})

    assert response.status_code == 403, response.text
    seams["create_project"].assert_not_called()


@pytest.mark.asyncio
async def test_root_creates_projects():
    seams, extra = _project_seams()
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await client.post("/projects", headers=AUTH, data={"project_name": "New"})

    assert response.status_code == 200, response.text
    seams["create_project"].assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, path, kwargs, side_effect",
    [
        ("put", f"/projects/{PROJECT_B.project_hash}", {"data": {"project_name": "Taken"}}, "update_project"),
        ("delete", f"/projects/{PROJECT_B.project_hash}", {}, "delete_project"),
        ("get", f"/projects/{PROJECT_B.project_hash}", {}, "get_project_stats"),
        ("get", f"/projects/{PROJECT_B.project_hash}/members", {}, "get_project_members_page"),
        ("get", f"/projects/{PROJECT_B.project_hash}/activity", {}, "get_recent_activity"),
        ("get", f"/projects/{PROJECT_B.project_hash}/stats", {}, "get_project_stats"),
        ("get", f"/projects/{PROJECT_B.project_hash}/groups", {}, "get_user_groups_for_project"),
    ],
)
async def test_admin_cannot_reach_a_project_it_is_not_assigned_to(method, path, kwargs, side_effect):
    seams, extra = _project_seams()
    with directory(session_for(ADMIN), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await getattr(client, method)(path, headers=AUTH, **kwargs)

    assert response.status_code == 403, f"{method.upper()} {path}: {response.status_code} {response.text}"
    seams[side_effect].assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, path, kwargs",
    [
        ("put", f"/projects/{PROJECT_A.project_hash}", {"data": {"project_name": "Renamed"}}),
        ("delete", f"/projects/{PROJECT_A.project_hash}", {}),
        ("get", f"/projects/{PROJECT_A.project_hash}", {}),
        ("get", f"/projects/{PROJECT_A.project_hash}/members", {}),
        ("get", f"/projects/{PROJECT_A.project_hash}/stats", {}),
        ("get", f"/projects/{PROJECT_A.project_hash}/groups", {}),
    ],
)
async def test_admin_still_administers_its_assigned_project(method, path, kwargs):
    seams, extra = _project_seams()
    with directory(session_for(ADMIN), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await getattr(client, method)(path, headers=AUTH, **kwargs)

    assert response.status_code == 200, f"{method.upper()} {path}: {response.status_code} {response.text}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, path, kwargs",
    [
        ("put", f"/projects/{PROJECT_A.project_hash}", {"data": {"project_name": "Taken"}}),
        ("delete", f"/projects/{PROJECT_A.project_hash}", {}),
        ("get", f"/projects/{PROJECT_A.project_hash}/members", {}),
        ("get", f"/projects/{PROJECT_A.project_hash}/groups", {}),
    ],
)
async def test_consumer_permission_names_grant_no_project_admin_scope(method, path, kwargs):
    seams, extra = _project_seams()
    with directory(session_for(CONSUMER_ADMIN), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await getattr(client, method)(path, headers=AUTH, **kwargs)

    assert response.status_code == 403, f"{method.upper()} {path}: {response.status_code} {response.text}"


@pytest.mark.asyncio
async def test_consumer_with_admin_permission_reads_its_own_project_as_a_member():
    seams, extra = _project_seams()
    with directory(session_for(CONSUMER_ADMIN), extra=extra):
        async with router_client(PROJECTS) as client:
            own = await client.get(f"/projects/{PROJECT_A.project_hash}", headers=AUTH)
            foreign = await client.get(f"/projects/{PROJECT_B.project_hash}", headers=AUTH)

    assert own.status_code == 200, own.text
    assert own.json()["user_access"]["access_level"] == "group_access"
    assert foreign.status_code == 403, foreign.text


@pytest.mark.asyncio
async def test_root_reaches_any_project():
    seams, extra = _project_seams()
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PROJECTS) as client:
            updated = await client.put(f"/projects/{PROJECT_B.project_hash}", headers=AUTH, data={"project_name": "B2"})
            deleted = await client.delete(f"/projects/{PROJECT_B.project_hash}", headers=AUTH)

    assert updated.status_code == 200, updated.text
    assert deleted.status_code == 200, deleted.text


DISTRIBUTION = {"qa_team": 8, "shared_team": 3, "empty_team": 0}
GROUPS_REACHING_A = [
    SimpleNamespace(id="g-qa", group_name="qa_team"),
    SimpleNamespace(id="g-shared", group_name="shared_team"),
    SimpleNamespace(id="g-empty", group_name="empty_team"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path", [f"/projects/{PROJECT_A.project_hash}", f"/projects/{PROJECT_A.project_hash}/stats"],
    ids=["details", "stats"],
)
@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        (ROOT, DISTRIBUTION),
        (ADMIN, {"qa_team": 8, "empty_team": 0}),
        (CONSUMER_ADMIN, {}),
    ],
    ids=["root", "admin", "consumer-with-group-access"],
)
async def test_group_distribution_names_only_groups_the_caller_administers(path, caller, expected):
    # `shared_team` also reaches a project the admin does not administer.
    in_scope = MagicMock(return_value=frozenset({"g-qa", "g-empty"}))
    seams, extra = _project_seams(
        get_project_stats=MagicMock(return_value={
            "total_users": 11, "total_groups": 3, "total_project_groups": 2,
            "group_distribution": dict(DISTRIBUTION),
        }),
        get_user_groups_for_project=MagicMock(return_value=GROUPS_REACHING_A),
        groups_in_scope=in_scope,
    )
    with directory(session_for(caller), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await client.get(path, headers=AUTH)

    assert response.status_code == 200, response.text
    statistics = response.json()["statistics"]
    assert statistics["group_distribution"] == expected
    assert (statistics["total_users"], statistics["total_groups"]) == (11, 3)
    scope_checks = [call.args[1:] for call in in_scope.call_args_list]
    if caller is ADMIN:
        assert scope_checks == [("user", ["g-qa", "g-shared", "g-empty"])]
    else:
        assert scope_checks == []
        seams["get_user_groups_for_project"].assert_not_called()
