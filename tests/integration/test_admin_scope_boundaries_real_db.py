"""Project ownership, actor attribution, and account scope through the mounted app."""
from uuid import uuid4

import httpx
import pytest

from src.main import app
from src.Util.api_key_security import generate_api_key_token
from src.Util.auth_lifecycle import issue_project_token_pair
from src.Util.cache_manager import cache_manager
from src.Util.db import db_api_keys
from src.Util.error_handler import ConflictError
from tests.integration.test_admin_visibility_real_db import graph
from tests.integration.test_oauth_real_db import _bind, _connection, cleanup

pytestmark = pytest.mark.real_db


@pytest.fixture
async def http(mock_redis, monkeypatch):
    monkeypatch.setattr(cache_manager, "redis", mock_redis)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        yield client


def session(user, project):
    token = issue_project_token_pair(user=user, project=project).access_token
    return {"Authorization": "Bearer " + token}


def create_key(owner, issuer, project):
    material = generate_api_key_token()
    public_id = material["public_id"]
    db_api_keys.create_api_key(
        key_id=public_id, public_id=public_id, owner_user_id=owner["id"], created_by=issuer["id"],
        project_id=project["id"], name="scope regression", description=None, expires_at=None,
        hash_algorithm="hmac-sha256-v1", secret_hash=material["secret_hash"],
        fingerprint=material["fingerprint"], secret_last4=material["secret_last4"],
    )
    return material


def audit_row(connection, request_id):
    connection.rollback()
    with connection.cursor() as cursor:
        cursor.execute("SELECT user_id, user_type, auth_method, project_id, affected_project_id "
                       "FROM api_audit_log WHERE request_id = %s", (request_id,))
        return cursor.fetchone()


@pytest.mark.parametrize("action", ["cache", "oauth"])
async def test_project_actions_are_visible_to_the_assigned_admin(graph, http, real_db_conn, cleanup, action):
    project = graph.a["project"]
    headers = session(graph.admin, project)
    request_id = uuid4().hex
    attributed = {**headers, "X-Request-ID": request_id}
    if action == "cache":
        path = "/system/cache/invalidate/project/" + project["id"]
        assert cache_manager.set_access_check(graph.shared["id"], project["id"], {"allowed": True})
        result = await http.post(path, headers=attributed)
        assert cache_manager.get_access_check(graph.shared["id"], project["id"]) is None
        activity_type = "admin_action"
    else:
        connection_id, _ = _connection(cleanup, owner_project_id=project["id"])
        _bind(project["id"], connection_id, group_id=None, mode="disabled", enabled=False)
        path = "/admin/oauth/projects/" + project["project_hash"] + "/bindings/google"
        result = await http.delete(path, headers=attributed)
        activity_type = "oauth_binding_removed"

    assert result.status_code == 200
    assert audit_row(real_db_conn, request_id)["affected_project_id"] == project["id"]
    listing = await http.get("/admin/audit/logs", headers=headers, params={"endpoint_path": path})
    assert listing.status_code == 200
    assert [row["request_id"] for row in listing.json()["logs"]] == [request_id]
    assert listing.json()["pagination"]["total"] == 1
    row = listing.json()["logs"][0]
    assert row["endpoint_path"] == row["route_pattern"] != path
    assert "{" in row["endpoint_path"] and "endpoint_digest" not in row
    feed = await http.get("/admin/activity", headers=headers, params={"user_id": graph.admin["id"]})
    assert feed.status_code == 200
    assert any(row["activity_type"] == activity_type and row["project"]["id"] == project["id"]
               for row in feed.json()["activities"])


@pytest.mark.parametrize("transport", ["header", "cookie"])
async def test_audit_actor_matches_the_credential_accepted_by_the_route(graph, http, real_db_conn, transport):
    project = graph.a["project"]
    admin_headers = session(graph.admin, project)
    bearer = admin_headers["Authorization"]
    key = create_key(graph.b["user"], graph.b["user"], graph.b["project"])
    headers = {"X-API-Key": key["token"], "X-Request-ID": uuid4().hex}
    if transport == "header":
        headers["Authorization"] = bearer
    else:
        http.cookies.set("access_token", bearer.split(" ", 1)[1])
    response = await http.get("/projects/" + project["project_hash"] + "/activity", headers=headers)
    assert response.status_code == 200
    assert audit_row(real_db_conn, headers["X-Request-ID"]) == {
        "user_id": graph.admin["id"], "user_type": "admin", "auth_method": "session",
        "project_id": project["id"], "affected_project_id": project["id"],
    }

    if transport == "cookie":
        headers["X-Request-ID"] = uuid4().hex
        response = await http.post("/auth/validate-api-key", headers=headers)
        assert response.status_code == 200
        row = audit_row(real_db_conn, headers["X-Request-ID"])
        assert (row["user_id"], row["auth_method"], row["project_id"]) == (
            graph.b["user"]["id"], "api_key", graph.b["project"]["id"],
        )


@pytest.fixture
def permission_group(real_db_conn):
    group_id = "pg-" + uuid4().hex
    with real_db_conn.cursor() as cursor:
        cursor.execute("INSERT INTO global_permission_groups (id,group_hash,group_name,group_display_name) "
                       "VALUES (%s,%s,%s,%s)", (group_id, group_id, group_id, "Scope regression"))
    real_db_conn.commit()
    yield group_id
    with real_db_conn.cursor() as cursor:
        cursor.execute("DELETE FROM user_permission_groups WHERE permission_group_id=%s", (group_id,))
        cursor.execute("DELETE FROM user_group_permission_groups WHERE permission_group_id=%s", (group_id,))
        cursor.execute("DELETE FROM permission_group_project_catalog WHERE permission_group_id=%s", (group_id,))
        cursor.execute("DELETE FROM global_permission_groups WHERE id=%s", (group_id,))
    real_db_conn.commit()


async def test_direct_permission_reads_writes_and_reverse_lookup_use_account_scope(graph, http, permission_group):
    project = graph.a["project"]
    admin = session(graph.admin, project)
    root = session(graph.root, project)
    users = (graph.shared, graph.b["user"], graph.root)
    paths = ["/permissions/users/" + user["user_hash"] + "/permission-groups" for user in users]
    assignment = {"permission_group_hash": permission_group}
    for path in paths:
        assert (await http.post(path, data=assignment, headers=admin)).status_code == 403
        assert (await http.post(path, data=assignment, headers=root)).status_code == 200
        assert (await http.delete(path + "/" + permission_group, headers=admin)).status_code == 403
    assert (await http.get(paths[0], headers=admin)).status_code == 200
    for path in paths[1:]:
        assert (await http.get(path, headers=admin)).status_code == 403

    reverse = "/permissions/permissions/groups/" + permission_group + "/users"
    for caller, expected in ((admin, {graph.shared["id"]}), (root, {u["id"] for u in users})):
        result = await http.get(reverse, headers=caller)
        assert result.status_code == 200
        assert result.json()["count"] == len(expected)
        assert {u["id"] for u in result.json()["users_with_direct_assignment"]} == expected
    assert (await http.delete(paths[0] + "/" + permission_group, headers=root)).status_code == 200
    assert (await http.get(reverse, headers=admin)).json()["count"] == 0


def _internal_keys(value):
    if isinstance(value, dict):
        return ({"id", "assigned_by", "added_by"} & value.keys()).union(*map(_internal_keys, value.values()))
    if isinstance(value, list):
        return set().union(*map(_internal_keys, value))
    return set()


async def test_user_group_permission_routes_use_group_scope(graph, http, permission_group, real_db_conn):
    """AA-21: the admin of A reads and changes only A's user groups; root sees every tenant's."""
    a, b = graph.a, graph.b
    admin = session(graph.admin, a["project"])
    root = session(graph.root, a["project"])
    with real_db_conn.cursor() as cursor:
        cursor.execute("SELECT group_hash FROM user_groups WHERE group_name=%s", ("admin_" + a["project"]["id"],))
        admins_of_a = cursor.fetchone()["group_hash"]
    own, foreign = a["user_group"]["group_hash"], b["user_group"]["group_hash"]
    form = {"permission_group_hash": permission_group}

    def assignments(group_hash):
        return "/permissions/admin/user-groups/" + group_hash + "/permission-groups"

    for group_hash in (own, foreign):
        assert (await http.post(assignments(group_hash), data=form, headers=root)).status_code == 200

    usage = "/permissions/permissions/groups/" + permission_group + "/user-groups"
    listed = await http.get(usage, headers=admin)
    assert listed.status_code == 200, listed.text
    assert [group["group_hash"] for group in listed.json()["user_groups"]] == [own]
    assert listed.json()["count"] == 1
    root_listing = await http.get(usage, headers=root)
    assert {group["group_hash"] for group in root_listing.json()["user_groups"]} == {own, foreign}
    for response in (listed, root_listing):
        assert not _internal_keys(response.json())
        for internal in (a["user_group"]["id"], b["user_group"]["id"], graph.root["id"]):
            assert internal not in response.text
    assert foreign not in listed.text and b["project"]["id"] not in listed.text

    read = await http.get(assignments(own), headers=admin)
    assert read.status_code == 200, read.text
    assert [group["group_hash"] for group in read.json()["permission_groups"]] == [permission_group]
    assert not _internal_keys(read.json()) and graph.root["id"] not in read.text
    refused = await http.get(assignments(foreign), headers=admin)
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "AUTHZ_2003"
    for method, path, kwargs in (
        ("POST", assignments(foreign), {"data": form}),
        ("DELETE", assignments(foreign) + "/" + permission_group, {}),
        ("POST", assignments(foreign) + "/bulk", {"data": {"permission_group_hashes": [permission_group]}}),
    ):
        assert (await http.request(method, path, headers=admin, **kwargs)).status_code == 403
    admin_group = await http.post(assignments(admins_of_a), data=form, headers=admin)
    assert admin_group.status_code == 403 and admin_group.json()["error"]["code"] == "AUTHZ_2002"
    assert (await http.get(usage, headers=root)).json()["count"] == 2  # nothing was written
    assert (await http.delete(assignments(own) + "/" + permission_group, headers=admin)).status_code == 200
    assert (await http.get(usage, headers=admin)).json()["count"] == 0

    catalog = "/permissions/permissions/groups/" + permission_group + "/project-catalog"
    for project in (a["project"], b["project"]):
        added = await http.post("/permissions/projects/" + project["project_hash"] + "/permission-group-catalog/"
                                + permission_group, headers=root)
        assert added.status_code == 200, added.text
    for caller, expected in ((admin, [a["project"]]), (root, [a["project"], b["project"]])):
        cataloged = await http.get(catalog, headers=caller)
        assert cataloged.status_code == 200, cataloged.text
        assert ({project["project_hash"] for project in cataloged.json()["cataloged_in_projects"]}
                == {project["project_hash"] for project in expected})
        assert not _internal_keys(cataloged.json())
        assert a["project"]["id"] not in cataloged.text and b["project"]["id"] not in cataloged.text


async def test_project_roster_filters_root_accounts_before_pagination(graph, http):
    project = graph.a["project"]
    path = "/projects/" + project["project_hash"] + "/members"
    admin = session(graph.admin, project)
    root = session(graph.root, project)
    for caller, expected in ((admin, 0), (root, 1)):
        response = await http.get(path, headers=caller, params={"user_type": "root", "limit": 1})
        assert response.status_code == 200
        body = response.json()
        if caller == admin:
            assert body["pagination"]["total"] == 0
        else:
            assert body["pagination"]["total"] >= 1
        assert len(body["members"]) == expected
    page = await http.get(path, headers=admin, params={"limit": 1})
    assert page.json()["pagination"]["total"] == 2
    last = await http.get(path, headers=admin, params={"limit": 1, "offset": 1})
    assert len(last.json()["members"]) == 1 and not last.json()["pagination"]["has_more"]


def test_root_key_issuance_and_legacy_provenance(graph, real_db_conn):
    project = graph.a["project"]
    with pytest.raises(ConflictError):
        create_key(graph.root, graph.admin, project)
    key = create_key(graph.root, graph.root, project)
    assert db_api_keys.validate_api_key_lookup(key["public_id"])["root_owner_authorized"] == 1
    # Earlier schemas had no issuance marker. Preserve self-issued keys only.
    with real_db_conn.cursor() as cursor:
        cursor.execute("UPDATE user_project_api_keys SET root_owner_authorized=NULL WHERE public_id=%s", (key["public_id"],))
    real_db_conn.commit()
    assert db_api_keys.validate_api_key_lookup(key["public_id"])["validation_status"] == "valid"
    with real_db_conn.cursor() as cursor:
        cursor.execute("UPDATE user_project_api_keys SET created_by=%s WHERE public_id=%s", (graph.admin["id"], key["public_id"]))
    real_db_conn.commit()
    assert db_api_keys.validate_api_key_lookup(key["public_id"])["validation_status"] != "valid"


async def test_project_key_pages_count_only_visible_owners(graph, http, real_factory):
    project = graph.a["project"]
    other_root = real_factory.create_user(user_type="root")
    root_key = create_key(other_root, graph.root, project)
    member_key = create_key(graph.shared, graph.shared, project)
    assert db_api_keys.validate_api_key_lookup(root_key["public_id"])["root_owner_authorized"] == 1
    for path, params in [
        ("/api-keys", {"project_hash": project["project_hash"]}),
        ("/api-keys/projects/" + project["project_hash"], {}),
    ]:
        for user, expected in ((graph.admin, 1), (graph.root, 2)):
            response = await http.get(path, params={**params, "limit": 1}, headers=session(user, project))
            assert response.status_code == 200
            page = response.json()["data"]
            assert page["total"] == expected and len(page["keys"]) == 1
            if user == graph.admin:
                assert page["keys"][0]["public_id"] == member_key["public_id"]
