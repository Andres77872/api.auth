"""Effective grants and authority in docs/USAGE/roles and docs/USAGE/permissions."""

from tests.e2e.journeys import create_admin, create_role, login, permission_bundle, unique


def _has(client, permission):
    return client.get(
        f"/permissions/users/me/permissions/check/{permission}"
    ).raise_for_status().json()["has_permission"]


def test_catalog_and_independent_grant_sources(root, project, member):
    name = unique("edit")
    bundle, permission = permission_bundle(root, name)
    catalog = f"/permissions/projects/{project.hash}/permission-group-catalog/{bundle}"
    root.post(catalog).raise_for_status()
    assert not _has(member.client, name)  # Catalog membership is only a recommendation.
    user_group = f"/permissions/admin/user-groups/{project.group}/permission-groups"
    direct = f"/permissions/users/{member.hash}/permission-groups"
    assignment = {"permission_group_hash": bundle}
    assert member.client.post(direct, data=assignment).status_code == 403
    root.post(user_group, data=assignment).raise_for_status()
    assert _has(member.client, name)
    root.post(direct, data=assignment).raise_for_status()
    sources = member.client.get("/permissions/users/me/permission-sources").raise_for_status().json()
    assert sources["summary"]["direct_count"] == 1
    assert sources["summary"]["user_group_count"] == 1
    root.delete(f"{user_group}/{bundle}").raise_for_status()
    assert _has(member.client, name)
    root.delete(f"{direct}/{bundle}").raise_for_status()
    assert not _has(member.client, name)
    root.delete(catalog).raise_for_status()
    root.delete(f"/roles/permission-groups/{bundle}/permissions/{permission}").raise_for_status()
    root.delete(f"/roles/permission-groups/{bundle}").raise_for_status()
    root.delete(f"/roles/permissions/{permission}").raise_for_status()


def test_global_role_delegates_only_the_granted_operation(root, browser, project, member):
    admin = create_admin(root, browser(), project)
    permission = {"permission_name": "manage_roles", "permission_display_name": "Manage roles"}
    assert admin.client.post("/roles/permissions", data=permission).status_code == 403
    group, _ = permission_bundle(root, "manage_roles")
    role = create_role(root, group)
    relation = f"/roles/{role}/permission-groups/{group}"
    path = f"/roles/users/{member.hash}/role"
    assert admin.client.put(path, data={"role_hash": role}).status_code == 403
    operation = {"role_name": unique("editor"), "role_display_name": "Editor"}
    assert member.client.post("/roles", data=operation).status_code == 403
    root.put(path, data={"role_hash": role}).raise_for_status()
    user = browser()
    login(user, project, member.username, member.password).raise_for_status()
    assert user.get("/roles/users/me/role").raise_for_status().json()["role"]["role_hash"] == role
    assert _has(user, "manage_roles")
    created = user.post("/roles", data=operation)
    assert created.status_code == 201
    assert user.post("/projects", data={"project_name": unique("denied")}).status_code == 403
    root.delete(path).raise_for_status()
    login(user, project, member.username, member.password).raise_for_status()
    assert not _has(user, "manage_roles")
    assert user.post("/roles", data={**operation, "role_name": unique("new")}).status_code == 403
    root.delete(relation).raise_for_status()
    root.delete(f"/roles/{role}").raise_for_status()
