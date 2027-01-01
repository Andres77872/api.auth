"""Ownership, administrative scope and revocation in docs/USAGE/api-keys."""

from tests.e2e.journeys import create_admin, create_project, create_role, permission_bundle, register, unique


def test_key_owner_and_revocation(browser, member, project):
    owner = member.client
    other = register(browser(), project.group).client
    service = browser()
    issue = owner.post("/users/api-keys", data={"project_hash": project.hash, "name": unique("key")})
    key = issue.raise_for_status().json()["data"]
    path = "/users/api-keys/" + key["public_id"]
    credential = {"X-API-Key": key["api_key"]}
    validate = "/auth/validate-api-key"
    result = service.post(validate, headers=credential).raise_for_status().json()
    assert result["user"]["user_hash"] == member.hash
    assert result["project"]["project_hash"] == project.hash
    assert result["api_key"]["public_id"] == key["public_id"]
    assert service.get("/auth/validate", headers=credential).status_code == 401
    assert other.get(path).status_code == 404
    assert other.delete(path).status_code == 404
    renamed = unique("renamed")
    owner.put(path, data={"name": renamed}).raise_for_status()
    details = owner.get(path).raise_for_status().json()["data"]
    listed, = owner.get("/users/api-keys").raise_for_status().json()["data"]["keys"]
    for row in (details, listed):
        assert row["name"] == renamed and row["public_id"] == key["public_id"]
        assert "api_key" not in row and "secret_hash" not in row
    owner.delete(path).raise_for_status()
    assert service.post(validate, headers=credential).status_code == 401
    assert owner.put(path, data={"name": unique("retry")}).status_code == 400
    assert owner.get("/auth/validate").raise_for_status().json()["valid"]


def test_administrators_can_only_manage_keys_in_scope(root, browser, project, member):
    account = create_admin(root, browser(), project)
    admin = account.client
    other = create_project(root)
    outside = register(browser(), other.group)
    requested = {"project_hash": project.hash, "user_hash": member.hash}
    foreign = {"project_hash": other.hash, "user_hash": outside.hash}
    # Being assigned the project and having manage_users are independent requirements.
    assert admin.post("/api-keys", data=requested).status_code == 403
    group, _ = permission_bundle(root, "manage_users")
    role = create_role(root, group)
    root.put(f"/roles/users/{account.hash}/role", data={"role_hash": role}).raise_for_status()
    assert admin.post("/api-keys", data=foreign).status_code == 403
    assert member.client.post("/api-keys", data=requested).status_code == 403
    first = admin.post("/api-keys", data=requested).raise_for_status().json()["data"]
    second = root.post("/api-keys", data=foreign).raise_for_status().json()["data"]
    listed = admin.get("/api-keys").raise_for_status().json()["data"]["keys"]
    assert {key["public_id"] for key in listed} == {first["public_id"]}
    assert admin.delete("/api-keys/" + second["public_id"]).status_code == 403
    assert outside.client.get("/users/api-keys/" + second["public_id"]).status_code == 200
    admin.delete("/api-keys/" + first["public_id"]).raise_for_status()
    assert browser().post("/auth/validate-api-key", headers={"X-API-Key": first["api_key"]}).status_code == 401
