"""Set up independent actors only through the documented application routes."""

import secrets
from dataclasses import dataclass, field

import httpx


ORIGIN = "https://127.0.0.1:9443"


def unique(prefix):
    return f"{prefix}_{secrets.token_hex(6)}"


@dataclass(frozen=True)
class Project:
    name: str
    hash: str
    group: str
    id: str


def create_project(root):
    name = unique("project")
    created = root.post("/projects", data={"project_name": name}).raise_for_status().json()
    project_hash = created["project"]["project_hash"]
    groups = root.get(f"/projects/{project_hash}/groups").raise_for_status().json()["user_groups"]
    # POST /projects creates user_<project_id>, admin_<project_id> and readonly_<project_id>.
    # The admin-assignment API takes that internal ID.
    regular, = [g for g in groups if g["group_name"].startswith("user_")]
    project_id = regular["group_name"].removeprefix("user_")
    assert {g["group_name"] for g in groups} >= {f"admin_{project_id}", f"readonly_{project_id}"}
    return Project(name, project_hash, regular["group_hash"], project_id)


@dataclass(frozen=True)
class Account:
    client: httpx.Client
    username: str
    password: str = field(repr=False)
    hash: str


def register(client, group):
    username = unique("member")
    password = secrets.token_urlsafe(24)
    reply = client.post("/auth/register", data={
        "username": username, "password": password, "user_group_hash": group,
    }).raise_for_status()
    user = reply.json()["user"]
    assert user["user_type"] == "consumer"
    return Account(client, username, password, user["user_hash"])


def create_admin(root, client, project):
    username = unique("admin")
    password = secrets.token_urlsafe(24)
    admin = root.post("/user-types/admin", data={
        "username": username, "password": password, "assigned_project_ids": [project.id],
    }).raise_for_status().json()["user"]
    assert admin["assigned_project_ids"] == [project.id]
    reply = login(client, project, username, password).raise_for_status()
    assert reply.json()["user"]["user_type"] == "admin"
    return Account(client, username, password, admin["user_hash"])


def login(client, project, username, password):
    return client.post("/auth/login", data={
        "username": username, "password": password, "project_hash": project.hash,
    })


def permission_bundle(root, name):
    permission = root.post("/roles/permissions", data={
        "permission_name": name, "permission_display_name": name,
    }).raise_for_status().json()["permission"]["permission_hash"]
    group = root.post("/roles/permission-groups", data={
        "group_name": unique("bundle"), "group_display_name": "Project editors",
    }).raise_for_status().json()["permission_group"]["group_hash"]
    root.post(f"/roles/permission-groups/{group}/permissions/{permission}").raise_for_status()
    return group, permission


def create_role(root, group):
    role = root.post("/roles", data={
        "role_name": unique("delegated"), "role_display_name": "Role manager",
    }).raise_for_status().json()["role"]["role_hash"]
    relation = f"/roles/{role}/permission-groups/{group}"
    root.post(relation).raise_for_status()
    return role
