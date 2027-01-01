"""Credential and profile changes in docs/USAGE/users."""

import secrets

from tests.e2e.journeys import login, unique


def test_change_password_preserves_only_calling_session(browser, member, project):
    current, other = member.client, browser()
    login(other, project, member.username, member.password).raise_for_status()
    password = secrets.token_urlsafe(24)
    change = {"current_password": member.password, "new_password": password}
    current.post("/auth/password/change", json=change).raise_for_status()
    assert current.get("/auth/validate").raise_for_status().json()["valid"]
    current.post("/auth/refresh").raise_for_status()
    assert other.get("/auth/validate").status_code == 401
    assert other.post("/auth/refresh").status_code == 401
    assert login(browser(), project, member.username, member.password).status_code == 401
    login(browser(), project, member.username, password).raise_for_status()


def test_rename_disable_and_restore_account(root, browser, member, project):
    renamed = unique("renamed")
    member.client.put("/users/profile", data={"username": renamed}).raise_for_status()
    profile = member.client.get("/users/profile").raise_for_status().json()
    assert profile["username"] == renamed and profile["user_hash"] == member.hash
    assert login(browser(), project, member.username, member.password).status_code == 401
    status = f"/users/{member.hash}/status"
    root.put(status, params={"is_active": False}).raise_for_status()
    assert member.client.get("/auth/validate").status_code == 401
    assert member.client.post("/auth/refresh").status_code == 401
    root.put(status, params={"is_active": True}).raise_for_status()
    assert member.client.get("/auth/validate").status_code == 401
    restored = login(browser(), project, renamed, member.password).raise_for_status().json()
    assert restored["user"]["user_hash"] == member.hash
