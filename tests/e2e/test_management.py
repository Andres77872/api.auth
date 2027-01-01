"""Group administration, audit history and key lookup from the dashboard."""

from tests.e2e.journeys import create_admin, create_project, login, register, unique


def test_operate_groups_and_trace_membership_from_both_sides(root, browser, project, member):
    users = "/admin/user-groups"
    projects = "/admin/project-groups"
    user_group = root.post(users, data={"group_name": unique("team")}).raise_for_status().json()["user_group"]
    project_group = root.post(projects, data={"group_name": unique("area")}).raise_for_status().json()["project_group"]
    for collection, key, group in ((users, "user_groups", user_group), (projects, "project_groups", project_group)):
        new = unique("renamed")
        root.put(collection + "/" + group["group_hash"], data={"group_name": new}).raise_for_status()
        page = root.get(collection, params={"search": new}).raise_for_status().json()
        assert [item["group_hash"] for item in page[key]] == [group["group_hash"]]
        group["group_name"] = new

    team = users + "/" + user_group["group_hash"]
    area = projects + "/" + project_group["group_hash"]
    second = register(browser(), project.group)
    batch = root.post("/admin/user-groups/bulk-assign", data={
        "user_hashes": [member.hash, second.hash], "group_names": [user_group["group_name"]],
    }).raise_for_status().json()
    assert batch["summary"]["success_count"] == 2 and not batch["errors"]
    root.post(area + "/projects", data={"project_hash": project.hash}).raise_for_status()
    root.post(team + "/project-groups", data={"project_group_hash": project_group["group_hash"]}).raise_for_status()
    membership = root.get(f"{users}/users/{member.hash}/groups").raise_for_status().json()
    assert user_group["group_hash"] in {group["group_hash"] for group in membership["groups"]}
    group = root.get(team).raise_for_status().json()
    assert {u["user_hash"] for u in group["members"]} == {member.hash, second.hash}
    assert [p["project_hash"] for p in group["accessible_projects"]] == [project.hash]
    assigned = root.get(area).raise_for_status().json()["assigned_projects"]
    assert [p["project_hash"] for p in assigned] == [project.hash]
    forward = root.get(team + "/project-groups").raise_for_status().json()["project_groups"]
    reverse = root.get(area + "/user-groups").raise_for_status().json()["user_groups"]
    assert [g["group_hash"] for g in forward] == [project_group["group_hash"]]
    assert [g["group_hash"] for g in reverse] == [user_group["group_hash"]]


def test_admin_key_updates_reach_owner_project_and_user_views(root, browser, project, member):
    admin = create_admin(root, browser(), project).client
    key = member.client.post("/users/api-keys", data={
        "project_hash": project.hash, "name": unique("personal"),
    }).raise_for_status().json()["data"]
    path = "/api-keys/" + key["public_id"]
    label = unique("production")
    admin.put(path, data={"name": label}).raise_for_status()
    assert admin.get(path).raise_for_status().json()["data"]["name"] == label
    for endpoint in ("/api-keys/users/" + member.hash, "/api-keys/projects/" + project.hash):
        entry, = admin.get(endpoint).raise_for_status().json()["data"]["keys"]
        assert entry["public_id"] == key["public_id"] and entry["name"] == label
        assert "api_key" not in entry
    assert member.client.get("/users" + path).raise_for_status().json()["data"]["name"] == label


def test_project_login_activity_is_visible_only_at_the_right_level(root, member, browser, project):
    admin = create_admin(root, browser(), project).client
    outsider = create_admin(root, browser(), create_project(root)).client
    login(browser(), project, member.username, member.password).raise_for_status()
    assert "user_login" in admin.get("/admin/activity/types").raise_for_status().json()["activity_types"]
    feed = admin.get("/admin/activity", params={
        "project_id": project.id, "activity_type_filter": "user_login",
    }).raise_for_status().json()["activities"]
    event = next(row for row in feed if row["user"]["user_hash"] == member.hash)
    detail = "/admin/activity/" + event["id"]
    assert outsider.get(detail).status_code == 404
    assert admin.get(detail).raise_for_status().json()["activity"]["user"]["user_hash"] == member.hash
    timeline = root.get("/admin/users/" + event["user"]["id"] + "/activity").raise_for_status().json()
    assert timeline["timeline"]
    public = member.client.get(f"/projects/{project.hash}/activity").raise_for_status().json()["activities"]
    visible = next(row for row in public if row["id"] == event["id"])
    assert {"user_id", "ip_address", "metadata", "details"}.isdisjoint(visible)


def test_audit_export_and_dashboard_match_a_real_project_change(root, member, project):
    path = "/projects/" + project.hash
    root.put(path, data={"project_description": unique("change")}).raise_for_status()
    filters = {"endpoint_path": path, "http_method": "PUT", "status_code": 200}
    export = {"source": "api_audit", "format": "json", "filters": filters}
    assert member.client.post("/admin/audit/export", json=export).status_code == 403
    log, = root.get("/admin/audit/logs", params=filters).raise_for_status().json()["logs"]
    records = root.post("/admin/audit/export", json=export).raise_for_status().json()
    assert [record["request_id"] for record in records] == [log["request_id"]]
    assert root.get("/admin/audit/statistics").raise_for_status().json()["overview"]["total_requests"] > 0
    events = root.get("/admin/audit/security-events").raise_for_status().json()
    assert events["summary"]["total"] >= len(events["events"])

    counts = root.get("/admin/health").raise_for_status().json()["metrics"]
    for resource in ("users", "projects"):
        stats = root.get(f"/admin/{resource}/statistics").raise_for_status().json()["statistics"]
        assert stats["total_" + resource] == counts["total_" + resource]
    overview = root.get("/admin/system/overview").raise_for_status().json()["system_overview"]
    assert overview["status"] != "error"
