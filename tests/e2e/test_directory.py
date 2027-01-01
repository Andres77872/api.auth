"""Project membership pages and authorization of changes to groups."""

from tests.e2e.journeys import create_admin, create_project, register, unique


def test_directory_pages_and_search_respect_project_membership(root, project, browser, member):
    second = register(browser(), project.group)
    private = register(browser(), create_project(root).group)
    admin = create_admin(root, browser(), project).client
    for account, expected in ((member, 1), (private, 0)):
        search = admin.get("/users/search/query", params={"q": account.username}).raise_for_status().json()
        assert search["total_matches"] == expected
        assert [u["user_hash"] for u in search["users"]] == ([account.hash] if expected else [])
    members = f"/projects/{project.hash}/members"
    assert member.client.get(members).status_code == 403
    found = []
    for offset in (0, 1):
        params = {"user_type": "consumer", "limit": 1, "offset": offset}
        page = admin.get(members, params=params).raise_for_status().json()
        assert page["pagination"]["total"] == 2
        assert page["pagination"]["has_more"] is (offset == 0)
        found.append(page["members"][0]["username"])
    assert found == sorted([member.username, second.username])

    stats = f"/projects/{project.hash}/stats"
    assert admin.get(stats).raise_for_status().json()["statistics"]["group_distribution"]
    assert member.client.get(stats).raise_for_status().json()["statistics"]["group_distribution"] == {}
    assert private.client.get(stats).status_code == 403


def test_bulk_membership_preflights_every_user_and_preserves_another_access_path(
    root, browser, member, project,
):
    admin = create_admin(root, browser(), project).client
    other = register(browser(), create_project(root).group)
    group = admin.post("/admin/user-groups", data={
        "group_name": unique("team"), "project_hash": project.hash,
    }).raise_for_status().json()["user_group"]
    path = "/admin/user-groups/" + group["group_hash"]
    members = path + "/members"
    batch = {"user_hashes": [member.hash, other.hash]}
    assert admin.post(members + "/bulk", json=batch).status_code == 403
    assert admin.get(members).raise_for_status().json()["members"] == []

    result = root.post(members + "/bulk", json=batch).raise_for_status().json()
    assert result["summary"]["success_count"] == 2
    listing = root.get(members).raise_for_status().json()["members"]
    assert {row["user_hash"] for row in listing} == {member.hash, other.hash}
    # An administrative binding alone does not grant the users access.
    session = other.client
    assert session.get(f"/projects/{project.hash}").status_code == 403
    details = root.get(f"/projects/{project.hash}").raise_for_status().json()
    container, = details["project_groups"]
    grants = path + "/project-groups"
    root.post(grants, data={"project_group_hash": container["group_hash"]}).raise_for_status()
    assert session.get(f"/projects/{project.hash}").status_code == 200
    summary = member.client.get("/users/access-summary").raise_for_status().json()["access_summary"]
    accessible, = summary["accessible_projects"]
    assert accessible["project_hash"] == project.hash and len(accessible["access_groups"]) == 2
    root.delete(grants + "/" + container["group_hash"]).raise_for_status()
    assert session.get(f"/projects/{project.hash}").status_code == 403
    assert member.client.get("/auth/validate").raise_for_status().json()["valid"]
