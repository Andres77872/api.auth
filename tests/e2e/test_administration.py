"""Project boundaries and administrative operations documented in docs/USAGE."""

from tests.e2e.journeys import create_admin, create_project, login, register, unique


def test_admin_visibility_and_live_assignment_changes(root, browser, project, member):
    other = create_project(root)
    admin = create_admin(root, browser(), project)
    client = admin.client
    outside = register(browser(), other.group)
    assert browser().post("/auth/platform/login", data={
        "username": member.username, "password": member.password,
    }).status_code == 403
    assert client.get(f"/users/{member.hash}").raise_for_status().json()["user"]["user_hash"] == member.hash
    assert client.get(f"/users/{outside.hash}").status_code == 403
    assert login(browser(), other, admin.username, admin.password).status_code == 403
    for caller in (client, member.client):
        assert caller.post("/projects", data={"project_name": unique("forbidden")}).status_code == 403
        visible = caller.get("/projects").raise_for_status().json()["projects"]
        assert {row["project_hash"] for row in visible} == {project.hash}

    path = f"/projects/{other.hash}"
    edit = {"project_description": unique("description")}
    assert client.put(path, data=edit).status_code == 403
    assert member.client.put(f"/projects/{project.hash}", data=edit).status_code == 403
    assert client.get(path + "/groups").status_code == 403
    assignments = f"/user-types/admin/{admin.hash}/projects"
    root.post(assignments + "/add", data={"project_id": other.id}).raise_for_status()
    client.put(path, data=edit).raise_for_status()
    observed = root.get(path).raise_for_status().json()["project"]
    assert observed["project_description"] == edit["project_description"]
    root.delete(f"{assignments}/{other.id}").raise_for_status()
    assert client.put(path, data=edit).status_code == 403
    assert client.get(f"/projects/{project.hash}/groups").status_code == 200
    root.delete(f"{assignments}/{project.id}").raise_for_status()
    assert client.get("/auth/validate").status_code == 401
    assert client.post("/auth/refresh").status_code == 401


def test_bulk_deactivation_does_not_affect_other_members(root, browser, member, project):
    other = register(browser(), project.group)
    unchanged = register(browser(), project.group)
    endpoint = "/admin/users/bulk-update"
    update = {"user_hashes": [member.hash, other.hash], "is_active": "false"}
    assert member.client.post(endpoint, data=update).status_code == 403
    result = root.post(endpoint, data=update).raise_for_status().json()
    assert result["summary"]["success_count"] == 2 and not result["errors"]
    for account in (member, other):
        assert account.client.get("/auth/validate").status_code == 401
        assert account.client.post("/auth/refresh").status_code == 401
    assert unchanged.client.get("/auth/validate").raise_for_status().json()["valid"]


def test_project_changes_are_auditable_and_deletion_removes_access(root, member, project):
    path = f"/projects/{project.hash}"
    name = unique("renamed")
    root.put(path, data={"project_name": name}).raise_for_status()
    assert member.client.get(path).raise_for_status().json()["project"]["project_name"] == name
    # Filter by the concrete path. The audit response exposes only its route template.
    filters = {"endpoint_path": path, "http_method": "PUT", "status_code": 200}
    assert member.client.get("/admin/audit/logs", params=filters).status_code == 403
    audit = root.get("/admin/audit/logs", params=filters).raise_for_status().json()
    record, = audit["logs"]
    assert record["endpoint_path"] == "/projects/{project_hash}"
    root.delete(path).raise_for_status()
    assert root.get(path).status_code == 404
    assert member.client.get("/auth/validate").status_code == 401


def test_promote_demote_and_remove_account(root, member, project):
    caller = member.client
    path = f"/user-types/{member.hash}/type"
    groups = f"/projects/{project.hash}/groups"
    promote = {"user_type": "admin", "assigned_project_ids": [project.id]}
    assert caller.put(path, data=promote).status_code == 403
    root.put(path, data=promote).raise_for_status()
    assert caller.get("/auth/validate").status_code == 401
    assert caller.post("/auth/refresh").status_code == 401
    login(caller, project, member.username, member.password).raise_for_status()
    assert caller.get(groups).status_code == 200
    root.put(path, data={"user_type": "consumer"}).raise_for_status()
    assert caller.get("/auth/validate").status_code == 401
    login(caller, project, member.username, member.password).raise_for_status()
    assert caller.get(groups).status_code == 403
    root.delete(f"/users/{member.hash}").raise_for_status()
    assert caller.get("/auth/validate").status_code == 401
    assert caller.post("/auth/refresh").status_code == 401
