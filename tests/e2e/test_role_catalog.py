"""Administration of roles and permission groups through the dashboard APIs."""

from tests.e2e.journeys import create_role, permission_bundle, register, unique


def _read(client, path):
    return client.get(path).raise_for_status().json()


def test_edit_role_catalog_and_follow_dependencies_in_both_directions(root, member, project):
    name = unique("publish")
    group, permission = permission_bundle(root, name)
    role = create_role(root, group)
    role_path = f"/roles/{role}"
    bundle_path = f"/roles/permission-groups/{group}"
    permission_path = f"/roles/permissions/{permission}"

    # An operator changes display labels. The machine identifiers must survive edits.
    for path, resource, field, label in (
        (role_path, "role", "role_display_name", "Publisher"),
        (bundle_path, "permission_group", "group_display_name", "Publishing actions"),
        (permission_path, "permission", "permission_display_name", "Publish article"),
    ):
        root.put(path, data={field: label}).raise_for_status()
        assert _read(member.client, path)[resource][field] == label
        items = _read(root, path.rsplit("/", 1)[0] + "?limit=100")[resource + "s"]
        assert any(item[field] == label for item in items)
    assert _read(root, permission_path)["permission"]["permission_name"] == name
    parents = _read(root, permission_path + "/permission-groups")["permission_groups"]
    assert [g["group_hash"] for g in parents] == [group]
    assert [r["role_hash"] for r in _read(root, bundle_path + "/roles")["roles"]] == [role]
    assert [g["group_hash"] for g in _read(root, role_path + "/permission-groups")["permission_groups"]] == [group]
    for path in (bundle_path, role_path):
        entries = _read(root, path + "/permissions")["permissions"]
        assert [entry["permission_hash"] for entry in entries] == [permission]

    catalog = f"/roles/projects/{project.hash}/catalog/roles"
    root.post(f"{catalog}/{role}").raise_for_status()
    assert _read(root, catalog)["count"] == 1
    assert _read(root, f"/roles/users/{member.hash}/role")["role"] is None
    root.delete(f"{catalog}/{role}").raise_for_status()
    assert _read(root, catalog)["count"] == 0


def test_bulk_role_assignment_and_removal_of_granted_permission(root, browser, project, member):
    second = register(browser(), project.group)
    name = unique("download")
    group, permission = permission_bundle(root, name)
    role = create_role(root, group)
    role_name = _read(root, f"/roles/{role}")["role"]["role_name"]
    bulk = f"/admin/projects/{project.hash}/bulk-assign-roles"
    data = {"user_hashes": [member.hash, second.hash], "role_names": [role_name]}
    assert member.client.post(bulk, data=data).status_code == 403
    result = root.post(bulk, data=data).raise_for_status().json()
    assert result["summary"]["success_count"] == 2 and not result["errors"]
    for person in (member, second):
        assert _read(person.client, "/roles/users/me/role")["role"]["role_hash"] == role
        assert name in _read(person.client, "/permissions/users/me/permissions")["permissions"]
    root.delete(f"/roles/permission-groups/{group}/permissions/{permission}").raise_for_status()
    for person in (member, second):
        assert name not in _read(person.client, "/permissions/users/me/permissions")["permissions"]


def test_trace_catalog_group_and_direct_grants(root, member, project):
    first, _ = permission_bundle(root, unique("import"))
    second, _ = permission_bundle(root, unique("export"))
    project_catalog = f"/permissions/projects/{project.hash}/permission-group-catalog"
    root.post(f"{project_catalog}/{first}").raise_for_status()
    graph = f"/permissions/permissions/groups/{first}"
    assert _read(root, project_catalog)["count"] == 1
    assert _read(root, graph + "/project-catalog")["count"] == 1

    groups = f"/permissions/admin/user-groups/{project.group}/permission-groups"
    result = root.post(groups + "/bulk", data={
        "permission_group_hashes": [first, second],
    }).raise_for_status().json()
    assert result["success_count"] == result["total_count"] == 2
    assert _read(root, groups)["count"] == 2
    assert _read(root, graph + "/user-groups")["count"] == 1
    direct = f"/permissions/users/{member.hash}/permission-groups"
    mine = "/permissions/users/me/permission-groups"
    assert _read(member.client, mine)["count"] == 0
    root.post(direct, data={"permission_group_hash": first}).raise_for_status()
    assert _read(root, direct)["count"] == 1
    assert _read(member.client, mine)["count"] == 1
    assert _read(root, graph + "/users")["count"] == 1
    root.delete(f"{direct}/{first}").raise_for_status()
    assert _read(root, graph + "/users")["count"] == 0
    assert _read(root, graph + "/user-groups")["count"] == 1
