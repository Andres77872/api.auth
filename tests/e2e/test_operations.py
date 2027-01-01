"""Administrative tasks from docs/USAGE/users and docs/USAGE/admin-usage-cases.md."""

import secrets

from tests.e2e.journeys import create_admin, create_project, login, unique


def test_cache_maintenance_preserves_refresh_and_project_boundaries(root, member, browser, project):
    admin = create_admin(root, browser(), project).client
    outside = create_project(root)
    assert browser().get("/system/ping").raise_for_status().json()["success"]
    path = "/system/cache/invalidate/project/"
    assert admin.post(path + outside.id).status_code == 403
    admin.post(path + project.id).raise_for_status()
    assert member.client.get("/auth/validate").raise_for_status().json()["valid"]

    user_path = "/system/cache/invalidate/user/" + member.hash
    assert admin.post(user_path).status_code == 403
    root.post(user_path).raise_for_status()
    assert member.client.get("/auth/validate").status_code == 401
    member.client.post("/auth/refresh").raise_for_status()
    assert admin.get("/auth/validate").raise_for_status().json()["valid"]

    assert admin.post("/system/cache/clear").status_code == 403
    root.post("/system/cache/clear").raise_for_status()
    for client in (root, admin, member.client):
        assert client.get("/auth/validate").status_code == 401
        client.post("/auth/refresh").raise_for_status()
        assert client.get("/auth/validate").raise_for_status().json()["valid"]


def test_replace_admin_projects_from_platform_session(root, browser, project):
    other = create_project(root)
    account = create_admin(root, browser(), project)
    platform = browser()
    platform.post("/auth/platform/login", data={
        "username": account.username, "password": account.password,
    }).raise_for_status()
    assigned = f"/user-types/admin/{account.hash}/projects"
    current = root.get(assigned).raise_for_status().json()
    assert [p["project_hash"] for p in current["assigned_projects"]] == [project.hash]
    update = {"assigned_project_ids": [other.id]}
    assert platform.put(assigned, data=update).status_code == 403
    assert root.put(assigned, data=update).raise_for_status().json()["success"]
    assert account.client.get("/auth/validate").status_code == 401
    assert login(browser(), project, account.username, account.password).status_code == 403
    login(account.client, other, account.username, account.password).raise_for_status()
    stats = account.client.get("/user-types/stats").raise_for_status().json()["statistics"]
    assert [p["project_id"] for p in stats["scope"]["assigned_projects"]] == [other.id]
    info = root.get(f"/user-types/{account.hash}/info").raise_for_status().json()["user_type_info"]
    assert [p["project_hash"] for p in info["assigned_projects"]] == [other.hash]


def test_operator_can_create_another_root_and_bulk_delete_protects_it(root, browser, member):
    credentials = {"username": unique("operator"), "password": secrets.token_urlsafe(24)}
    assert member.client.post("/user-types/root", data=credentials).status_code == 403
    operator = root.post("/user-types/root", data=credentials).raise_for_status().json()["user"]
    second = browser()
    second.post("/auth/platform/login", data=credentials).raise_for_status()
    roots = second.get("/user-types/users/root").raise_for_status().json()["users"]
    assert operator["user_hash"] in {row["user_hash"] for row in roots}
    path = "/admin/users/bulk-delete"
    batch = {"user_hashes": [member.hash, operator["user_hash"]]}
    assert root.post(path, data=batch).status_code == 400
    assert member.client.get("/auth/validate").status_code == 200
    result = root.post(path, data={**batch, "confirm_deletion": True}).raise_for_status().json()
    assert result["summary"]["success_count"] == 1 and result["summary"]["protected_count"] == 1
    assert member.client.get("/auth/validate").status_code == 401
    assert second.get("/admin/dashboard/stats").status_code == 200
    assert root.delete(f"/users/{member.hash}/hard").status_code == 200
    lookup = {"search": member.username, "include_inactive": True}
    assert root.get("/users/list", params=lookup).raise_for_status().json()["users"] == []


def test_operator_rename_and_role_change_have_different_session_effects(root, member, project):
    path = f"/users/{member.hash}"
    name = unique("renamed")
    root.put(path, data={"username": name}).raise_for_status()
    assert member.client.get("/users/profile").raise_for_status().json()["username"] == name
    root.patch(path + "/type", data={"user_type": "admin"}).raise_for_status()
    assert member.client.get("/auth/validate").status_code == 401
    assert login(member.client, project, name, member.password).status_code == 403
    member.client.post("/auth/platform/login", data={"username": name, "password": member.password}).raise_for_status()
    assert member.client.get("/projects").raise_for_status().json()["projects"] == []
    root.patch(path + "/type", data={"user_type": "consumer"}).raise_for_status()
    assert member.client.get("/auth/validate").status_code == 401


def test_reserved_project_actions_cannot_report_a_successful_change(root, member, project):
    # Both PATCH contracts explicitly reserve these operations for a future release.
    for action, data in (("archive", {"archived": True}), ("owner", {"new_owner_hash": member.hash})):
        endpoint = f"/projects/{project.hash}/{action}"
        assert member.client.patch(endpoint, data=data).status_code == 403
        rejected = root.patch(endpoint, data=data)
        assert rejected.status_code == 501 and rejected.json()["error"]["code"] == "INT_7006"
    assert member.client.get("/auth/validate").raise_for_status().json()["valid"]
    assert member.client.get(f"/projects/{project.hash}/groups").status_code == 403
