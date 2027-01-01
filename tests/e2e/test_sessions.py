"""Registration, login and token contracts in docs/USAGE/authentication-usage-cases.md."""

import secrets

from tests.e2e.journeys import create_project, login, register, unique


def test_register_login_refresh_logout(browser, member, project):
    session = member.client
    data = session.get("/auth/validate").raise_for_status().json()
    assert data["user"]["user_hash"] == member.hash
    assert data["project"]["project_hash"] == project.hash
    assert data["session"]["scope"] == "project"
    visitor = browser()
    assert visitor.get("/auth/validate").status_code == 401
    assert visitor.post("/auth/register", data={
        "username": member.username, "password": member.password, "user_group_hash": project.group,
    }).status_code == 409
    assert login(visitor, project, member.username, secrets.token_urlsafe()).status_code == 401
    signed_in = login(visitor, project, member.username, member.password).raise_for_status().json()
    assert {p["project_hash"] for p in signed_in["accessible_projects"]} == {project.hash}
    assert {g["group_hash"] for g in signed_in["user_groups"]} == {project.group}

    rotated = visitor.post("/auth/refresh").raise_for_status().json()
    assert rotated["access_token"] != signed_in["access_token"]
    assert rotated["refresh_token"] != signed_in["refresh_token"]
    stale = browser()
    assert stale.get("/auth/validate", headers={
        "Authorization": "Bearer " + signed_in["access_token"],
    }).status_code == 401
    duplicate = stale.post("/auth/refresh", data={"refresh_token": signed_in["refresh_token"]})
    assert duplicate.status_code == 401
    assert duplicate.json()["error"]["code"] == "AUTH_1022"
    assert visitor.get("/auth/validate").raise_for_status().json()["valid"]
    visitor.post("/auth/logout").raise_for_status()
    assert "access_token" not in visitor.cookies and "refresh_token" not in visitor.cookies
    assert stale.post("/auth/refresh", data={"refresh_token": rotated["refresh_token"]}).status_code == 401
    assert stale.get("/auth/validate", headers={
        "Authorization": "Bearer " + rotated["access_token"],
    }).status_code == 401
    assert session.get("/auth/validate").raise_for_status().json()["valid"]


def test_group_grant_switch_and_revocation(root, browser, member, project):
    other = create_project(root)
    session = member.client
    switch = {"project_hash": other.hash}
    assert session.post("/auth/switch-project", data=switch).status_code == 403
    assert session.get(f"/projects/{other.hash}").status_code == 403
    membership = f"/admin/user-groups/{other.group}/members"
    root.post(membership, data={"user_hash": member.hash}).raise_for_status()
    switched = session.post("/auth/switch-project", data=switch).raise_for_status().json()
    assert switched["project"]["project_hash"] == other.hash
    assert session.get("/auth/validate").raise_for_status().json()["project"]["project_hash"] == other.hash
    first = browser()
    login(first, project, member.username, member.password).raise_for_status()
    root.delete(f"{membership}/{member.hash}").raise_for_status()
    assert session.get("/auth/validate").status_code == 401
    assert session.post("/auth/refresh").status_code == 401
    assert first.get("/auth/validate").raise_for_status().json()["project"]["project_hash"] == project.hash


def test_registration_without_access_then_grant_via_groups(root, browser, project):
    user_group = root.post("/admin/user-groups", data={
        "group_name": unique("readers"),
    }).raise_for_status().json()["user_group"]["group_hash"]
    member = register(browser(), user_group)
    assert "access_token" not in member.client.cookies
    assert member.client.get("/auth/validate").status_code == 401
    container = root.post("/admin/project-groups", data={
        "group_name": unique("products"),
    }).raise_for_status().json()["project_group"]["group_hash"]
    projects = f"/admin/project-groups/{container}/projects"
    grants = f"/admin/user-groups/{user_group}/project-groups"
    root.post(projects, data={"project_hash": project.hash}).raise_for_status()
    root.post(grants, data={"project_group_hash": container}).raise_for_status()
    login(member.client, project, member.username, member.password).raise_for_status()
    assert member.client.get("/auth/validate").raise_for_status().json()["valid"]
    root.delete(f"{grants}/{container}").raise_for_status()
    assert member.client.get("/auth/validate").status_code == 401
    root.delete(f"{projects}/{project.hash}").raise_for_status()
    root.delete(f"/admin/project-groups/{container}").raise_for_status()
    root.delete(f"/admin/user-groups/{user_group}").raise_for_status()
