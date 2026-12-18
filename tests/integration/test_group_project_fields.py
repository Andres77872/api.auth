"""Group responses name the project each group belongs to.

Default group names carry the internal project id (`admin_<project id>`), which clients never
see. The admin group routes, `GET /projects/{hash}/groups` and `GET /projects/{hash}` add
`scope_project` plus `default_role` / `is_project_default`, and name a project only for callers
allowed to see it. The lookup query is answered by a cursor double; which projects get named is
decided by the routes.
"""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tests.integration.admin_scope_support import (
    ADMIN, AUTH, CONSUMER_ADMIN, PROJECT_A, PROJECT_B, ROOT, directory, router_client, session_for,
)
from tests.support import make_db_connection_mock, make_db_cursor_mock

pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

PROJECTS = "src.routes.projects"
UG = "src.routes.admin_user_groups"
PG = "src.routes.admin_project_groups"


def _group(group_id, name):
    return SimpleNamespace(
        id=group_id, group_hash=f"GH-{group_id}", group_name=name, group_description=None,
        member_count=0, created_at=datetime.now(timezone.utc), updated_at=None,
    )


ADMIN_A = _group("ug-1", f"admin_{PROJECT_A.id}")
TEAM_B = _group("ug-2", "team")
DEFAULT_A = _group("pg-1", f"default_{PROJECT_A.id}")
SHARED_B = _group("pg-2", "shared")

NAMED_A = {
    "project_hash": PROJECT_A.project_hash,
    "project_name": PROJECT_A.project_name,
    "project_description": PROJECT_A.project_description,
}

# One cursor answers both lookups, so every row carries both kinds of flag.
LOOKUP_ROWS = [
    {"group_id": group_id, "project_id": project.id, "project_hash": project.project_hash,
     "project_name": project.project_name, "project_description": project.project_description,
     "default_role": role, "is_project_default": default}
    for group_id, project, role, default in (
        ("ug-1", PROJECT_A, "admin", 0),
        ("ug-2", PROJECT_B, None, 0),
        ("pg-1", PROJECT_A, None, 1),
        ("pg-2", PROJECT_B, None, 0),
    )
]


def _lookup():
    connection = make_db_connection_mock(make_db_cursor_mock(fetchone=(1,), fetchall=LOOKUP_ROWS))
    return ("src.Util.db_config.get_connection", MagicMock(return_value=connection))


def _by_name(items):
    return {item["group_name"]: item for item in items}


@pytest.mark.asyncio
async def test_project_user_groups_name_the_project_each_group_belongs_to():
    extra = [
        (f"{PROJECTS}.get_user_groups_for_project", MagicMock(return_value=[ADMIN_A, TEAM_B])),
        _lookup(),
    ]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await client.get(f"/projects/{PROJECT_A.project_hash}/groups", headers=AUTH)

    assert response.status_code == 200, response.text
    groups = _by_name(response.json()["user_groups"])
    assert groups[ADMIN_A.group_name]["scope_project"] == NAMED_A
    assert groups[ADMIN_A.group_name]["default_role"] == "admin"
    assert groups["team"]["scope_project"]["project_name"] == PROJECT_B.project_name
    assert groups["team"]["default_role"] is None


@pytest.mark.asyncio
async def test_admins_see_only_their_projects_named():
    extra = [
        (f"{PROJECTS}.get_user_groups_for_project", MagicMock(return_value=[ADMIN_A, TEAM_B])),
        (f"{PROJECTS}.groups_in_scope", MagicMock(side_effect=lambda scope, kind, ids: frozenset(map(str, ids)))),
        _lookup(),
    ]
    with directory(session_for(ADMIN), extra=extra):
        async with router_client(PROJECTS) as client:
            response = await client.get(f"/projects/{PROJECT_A.project_hash}/groups", headers=AUTH)

    assert response.status_code == 200, response.text
    groups = _by_name(response.json()["user_groups"])
    assert groups[ADMIN_A.group_name]["scope_project"] == NAMED_A
    assert groups["team"]["scope_project"] is None
    assert groups["team"]["default_role"] is None


def _details_seams():
    return [
        (f"{PROJECTS}.get_project_stats", MagicMock(return_value={})),
        (f"{PROJECTS}.get_user_groups_for_user", MagicMock(return_value=[])),
        (f"{PROJECTS}.get_project_groups_for_project", MagicMock(return_value=[DEFAULT_A, SHARED_B])),
        _lookup(),
    ]


@pytest.mark.asyncio
async def test_project_details_name_another_project_only_for_its_administrators():
    with directory(session_for(CONSUMER_ADMIN), extra=_details_seams()):
        async with router_client(PROJECTS) as client:
            member = await client.get(f"/projects/{PROJECT_A.project_hash}", headers=AUTH)
    with directory(session_for(ROOT), extra=_details_seams()):
        async with router_client(PROJECTS) as client:
            root = await client.get(f"/projects/{PROJECT_A.project_hash}", headers=AUTH)

    assert member.status_code == 200, member.text
    seen_by_member = _by_name(member.json()["project_groups"])
    assert seen_by_member[DEFAULT_A.group_name]["scope_project"] == NAMED_A
    assert seen_by_member[DEFAULT_A.group_name]["is_project_default"] is True
    assert seen_by_member["shared"]["scope_project"] is None
    assert seen_by_member["shared"]["is_project_default"] is None

    assert root.status_code == 200, root.text
    seen_by_root = _by_name(root.json()["project_groups"])
    assert seen_by_root["shared"]["scope_project"]["project_name"] == PROJECT_B.project_name
    assert seen_by_root["shared"]["is_project_default"] is False


@pytest.mark.asyncio
async def test_admin_user_group_routes_name_the_group_project():
    links = [{"group_id": "pg-1", "group_hash": "GH-pg-1", "group_name": DEFAULT_A.group_name,
              "group_description": None, "created_at": None, "is_active": True,
              "granted_at": None, "granted_by": None}]
    extra = [
        (f"{UG}.scoped_group_page", MagicMock(return_value=([ADMIN_A, TEAM_B], 2))),
        (f"{UG}.user_group_member_counts", MagicMock(return_value={})),
        (f"{UG}.get_users_in_group", MagicMock(return_value=[])),
        (f"{UG}.get_user_group_by_hash", MagicMock(return_value=ADMIN_A)),
        (f"{UG}.get_projects_for_user_group",
         MagicMock(return_value=[(PROJECT_A.id, PROJECT_A.project_hash, PROJECT_A.project_name,
                                  PROJECT_A.project_description)])),
        (f"{UG}.get_project_groups_for_user_group", MagicMock(return_value=links)),
        _lookup(),
    ]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(UG) as client:
            listed = await client.get("/admin/user-groups", headers=AUTH)
            details = await client.get(f"/admin/user-groups/{ADMIN_A.group_hash}", headers=AUTH)

    assert listed.status_code == 200, listed.text
    listed_groups = _by_name(listed.json()["user_groups"])
    assert listed_groups[ADMIN_A.group_name]["scope_project"] == NAMED_A
    assert listed_groups[ADMIN_A.group_name]["default_role"] == "admin"

    assert details.status_code == 200, details.text
    body = details.json()
    assert body["user_group"]["scope_project"] == NAMED_A
    assert body["user_group"]["default_role"] == "admin"
    assert body["accessible_projects"] == [{
        "project_hash": PROJECT_A.project_hash, "project_name": PROJECT_A.project_name,
        "project_description": PROJECT_A.project_description, "created_at": None, "updated_at": None,
    }]
    link = body["accessible_project_groups"][0]
    assert link["scope_project"] == NAMED_A
    assert link["is_project_default"] is True


@pytest.mark.asyncio
async def test_admin_project_group_list_names_the_group_project():
    extra = [
        (f"{PG}.scoped_group_page", MagicMock(return_value=([DEFAULT_A, SHARED_B], 2))),
        (f"{PG}.project_group_project_counts", MagicMock(return_value={})),
        _lookup(),
    ]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(PG) as client:
            response = await client.get("/admin/project-groups", headers=AUTH)

    assert response.status_code == 200, response.text
    groups = _by_name(response.json()["project_groups"])
    assert groups[DEFAULT_A.group_name]["scope_project"] == NAMED_A
    assert groups[DEFAULT_A.group_name]["is_project_default"] is True
    assert groups["shared"]["is_project_default"] is False
