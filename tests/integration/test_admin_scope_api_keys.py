"""Admin API-key listings stay inside the caller's administrative scope.

`GET /api-keys` used to (a) list every key of `user_hash` in all projects once
`project_hash` passed the scope gate, and (b) ignore `user_hash` for admins without
`project_hash`. Consumers holding `admin` through a global role have no admin scope.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pymysql
import pytest

from tests.integration.admin_scope_support import (
    ADMIN, AUTH, CONSUMER_ADMIN, MEMBER_A, MEMBER_B, PROJECT_A, PROJECT_B, PROJECTS, ROOT, directory, router_client,
    session_for,
)


pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

API_KEYS = "src.routes.api_keys"


def _key(key_id, owner, project):
    return {
        "id": key_id, "public_id": f"pub{key_id}", "name": key_id, "description": None,
        "project_id": project.id, "owner_user_id": owner.id, "is_active": True,
    }


KEYS = [
    _key("k1", MEMBER_A, PROJECT_A),
    _key("k2", MEMBER_A, PROJECT_B),
    _key("k3", MEMBER_B, PROJECT_B),
    _key("k4", CONSUMER_ADMIN, PROJECT_A),
    _key("k5", ROOT, PROJECT_A),
]


def _key_page(*, limit, offset, owner_user_id=None, project_ids=None, active_only=False, include_root=True):
    """``api_key_page`` over ``KEYS`` (newest first): every filter applies before the page is cut."""
    projects = None if project_ids is None else {str(project_id) for project_id in project_ids}
    rows = [
        key for key in KEYS
        if (owner_user_id is None or key["owner_user_id"] == owner_user_id)
        and (projects is None or key["project_id"] in projects)
        and (not active_only or key["is_active"])
        and (include_root or key["owner_user_id"] != ROOT.id)
    ]
    return rows[offset:offset + limit], len(rows)


def _seams(page=None):
    return [(f"{API_KEYS}.api_key_page", page or MagicMock(side_effect=_key_page))]


async def _list(caller, **params):
    with directory(session_for(caller), extra=_seams()):
        async with router_client(API_KEYS) as client:
            return await client.get("/api-keys", params=params, headers=AUTH)


def _ids(response):
    return sorted(k["id"] for k in response.json()["data"]["keys"])


@pytest.mark.asyncio
async def test_user_and_project_filters_intersect_for_admins():
    response = await _list(ADMIN, user_hash=MEMBER_A.user_hash, project_hash=PROJECT_A.project_hash)

    assert response.status_code == 200, response.text
    assert _ids(response) == ["k1"], "a key of the user in a project outside the admin's scope leaked"
    assert response.json()["data"]["total"] == 1


@pytest.mark.asyncio
async def test_admin_user_filter_is_honoured_without_project_hash():
    response = await _list(ADMIN, user_hash=MEMBER_A.user_hash)

    assert response.status_code == 200, response.text
    assert _ids(response) == ["k1"]


@pytest.mark.asyncio
async def test_admin_cannot_list_a_user_outside_its_projects():
    response = await _list(ADMIN, user_hash=MEMBER_B.user_hash)

    assert response.status_code == 403, response.text


@pytest.mark.asyncio
async def test_admin_without_filters_sees_only_its_projects_keys():
    response = await _list(ADMIN)

    assert response.status_code == 200, response.text
    assert _ids(response) == ["k1", "k4"]


@pytest.mark.asyncio
async def test_root_filters_intersect_too():
    response = await _list(ROOT, user_hash=MEMBER_A.user_hash, project_hash=PROJECT_B.project_hash)

    assert response.status_code == 200, response.text
    assert _ids(response) == ["k2"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params", [{}, {"project_hash": PROJECT_A.project_hash}, {"user_hash": MEMBER_A.user_hash}], ids=["none", "project", "user"],
)
async def test_consumer_with_admin_permission_lists_nothing(params):
    response = await _list(CONSUMER_ADMIN, **params)

    assert response.status_code == 403, response.text


@pytest.mark.asyncio
async def test_user_key_listing_route_is_scoped_too():
    with directory(session_for(CONSUMER_ADMIN), extra=_seams()):
        async with router_client(API_KEYS) as client:
            consumer = await client.get(f"/api-keys/users/{MEMBER_A.user_hash}", headers=AUTH)
    with directory(session_for(ADMIN), extra=_seams()):
        async with router_client(API_KEYS) as client:
            admin = await client.get(f"/api-keys/users/{MEMBER_A.user_hash}", headers=AUTH)

    assert consumer.status_code == 403, consumer.text
    assert admin.status_code == 200, admin.text
    assert _ids(admin) == ["k1"]
    assert admin.json()["data"]["total"] == 1


@pytest.mark.asyncio
async def test_admin_cannot_issue_or_manage_root_owned_credentials():
    record = {**_key("k5", ROOT, PROJECT_A), "owner_user_type": "root"}
    writers = {name: MagicMock() for name in ("create_api_key", "update_api_key", "revoke_api_key_with_cache_invalidation")}
    seams = [
        (f"{API_KEYS}._require_recent_reauth_for_admin_api_key_mutation", MagicMock()),
        (f"{API_KEYS}.get_api_key_by_public_id", MagicMock(return_value=record)),
        *((f"{API_KEYS}.{name}", writer) for name, writer in writers.items()),
    ]
    with directory(session_for(ADMIN), extra=seams):
        async with router_client(API_KEYS) as client:
            for method, path, data in [
                ("POST", "/api-keys", {"user_hash": ROOT.user_hash, "project_hash": PROJECT_A.project_hash}),
                ("GET", "/api-keys/k5", None),
                ("PUT", "/api-keys/k5", {"name": "renamed"}),
                ("DELETE", "/api-keys/k5", None),
            ]:
                response = await client.request(method, path, data=data, headers=AUTH)
                assert response.status_code == 403, (method, response.text)
    for writer in writers.values():
        writer.assert_not_called()
    response = await _list(ADMIN, user_hash=ROOT.user_hash, project_hash=PROJECT_A.project_hash)
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_admin_without_filters_pages_across_all_its_projects():
    # Each project used to be read with the same offset, so later pages lost keys.
    page = MagicMock(side_effect=_key_page)
    extra = [
        *_seams(page),
        ("src.Util.db.get_admin_assigned_projects", MagicMock(return_value=[PROJECT_A.id, PROJECT_B.id])),
    ]
    with directory(session_for(ADMIN), extra=extra):
        async with router_client(API_KEYS) as client:
            pages = [
                await client.get("/api-keys", params={"limit": 3, "offset": offset}, headers=AUTH)
                for offset in (0, 3)
            ]

    assert [response.status_code for response in pages] == [200, 200], [response.text for response in pages]
    listed = [key["id"] for response in pages for key in response.json()["data"]["keys"]]
    assert sorted(listed) == ["k1", "k2", "k3", "k4"], "keys repeated or lost between pages (root's k5 stays out)"
    assert [response.json()["data"]["total"] for response in pages] == [4, 4]
    assert page.call_count == 2
    for call in page.call_args_list:
        assert set(call.kwargs["project_ids"]) == {PROJECT_A.id, PROJECT_B.id}
        assert call.kwargs["include_root"] is False


OWN_KEYS = "src.routes.user_api_keys"


async def _own_keys(page, **params):
    extra = [
        (f"{OWN_KEYS}.api_key_page", page),
        (f"{OWN_KEYS}.get_project_by_hash", MagicMock(side_effect=lambda project_hash, *a, **k: PROJECTS.get(project_hash))),
    ]
    with directory(session_for(MEMBER_A), extra=extra):
        async with router_client(OWN_KEYS) as client:
            return await client.get("/users/api-keys", params=params, headers=AUTH)


@pytest.mark.asyncio
async def test_own_key_filters_apply_before_the_page_is_cut():
    # The newest key (k1) is in project A; filtering the cut page used to leave it empty with total 0.
    page = MagicMock(side_effect=_key_page)
    response = await _own_keys(page, project_hash=PROJECT_B.project_hash, active_only="true", limit=1)

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert [key["id"] for key in data["keys"]] == ["k2"]
    assert data["total"] == 1
    page.assert_called_once_with(
        owner_user_id=MEMBER_A.id, project_ids=[PROJECT_B.id], active_only=True, limit=1, offset=0,
    )


@pytest.mark.asyncio
async def test_own_key_listing_rejects_an_unknown_project():
    page = MagicMock(side_effect=_key_page)
    response = await _own_keys(page, project_hash="ph-unknown")

    assert response.status_code == 404, response.text
    page.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("module_name", "caller", "path"),
    [
        (OWN_KEYS, MEMBER_A, "/users/api-keys"),
        (API_KEYS, ADMIN, "/api-keys"),
        (API_KEYS, ADMIN, f"/api-keys/projects/{PROJECT_A.project_hash}"),
        (API_KEYS, ADMIN, f"/api-keys/users/{MEMBER_A.user_hash}"),
    ],
    ids=["own", "admin-all", "project", "user"],
)
async def test_a_failed_key_read_is_an_error_not_an_empty_list(module_name, caller, path):
    down = MagicMock(side_effect=pymysql.err.OperationalError(2003, "database down"))
    with directory(session_for(caller), extra=[("src.Util.db.db_api_keys.get_connection", down)]):
        async with router_client(module_name) as client:
            response = await client.get(path, headers=AUTH)

    assert response.status_code == 500, response.text
    assert response.json()["error"]["code"].startswith("DB_60")
    down.assert_called()
