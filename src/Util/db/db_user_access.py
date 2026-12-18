"""Batch reads behind the user list, the profile routes and the user-type list.

Each function does in one query, for many users, groups or projects, what a stored procedure
did for one at a time. It keeps that procedure's filters and order and adds a unique
tie-break. A page or a profile then costs a fixed number of queries, however many rows,
groups or projects it holds. A database error raises; nothing is turned into an empty list.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from pymysql.cursors import DictCursor

from src.Util.db_config import get_connection

# The capability lists get_user_type_info has always returned for each user type.
ROOT_CAPABILITIES = (
    "unrestricted_access", "global_admin", "create_root_users", "manage_all_projects", "manage_all_users",
)
ADMIN_CAPABILITIES = (
    "project_admin", "manage_project_users", "manage_project_groups", "manage_project_permissions",
)
CONSUMER_CAPABILITIES = ("global_role_permissions", "group_based_access", "project_access_via_groups")

_LIVE_PROJECT = "p.is_active = 1 AND (p.archived = FALSE OR p.archived IS NULL)"

# sp_get_user_accessible_projects for users that are not root: the projects reached through
# active memberships, user groups, project-group links and project-group members.
_REACHED_PROJECTS = f"""
    FROM user_group_members ugm
    JOIN user_groups ug ON ug.id = ugm.user_group_id AND ug.is_active = 1
    JOIN user_group_project_groups ugpg ON ugpg.user_group_id = ug.id AND ugpg.is_active = 1
    JOIN project_groups pg ON pg.id = ugpg.project_group_id AND pg.is_active = 1
    JOIN project_group_members pgm ON pgm.project_group_id = pg.id AND pgm.is_active = 1
    JOIN projects p ON p.id = pgm.project_id AND {_LIVE_PROJECT}
    WHERE ugm.user_id IN %s AND ugm.is_active = 1
"""

# sp_get_admin_assigned_projects and sp_get_admin_project_assignments_with_details: the live
# projects whose `admin_<project id>` group an active admin user belongs to.
_ADMIN_PROJECTS = f"""
    FROM projects p
    JOIN project_group_members pgm ON p.id = pgm.project_id AND pgm.is_active = 1
    JOIN project_groups pg ON pgm.project_group_id = pg.id AND pg.is_active = 1
    JOIN user_group_project_groups ugpg ON pg.id = ugpg.project_group_id AND ugpg.is_active = 1
    JOIN user_groups ug ON ugpg.user_group_id = ug.id AND ug.is_active = 1
    JOIN user_group_members ugm ON ug.id = ugm.user_group_id AND ugm.is_active = 1
    JOIN users u ON u.id = ugm.user_id AND u.is_active = 1 AND u.user_type = 'admin'
    WHERE ugm.user_id IN %s AND {_LIVE_PROJECT} AND ug.group_name = CONCAT('admin_', p.id)
"""


def _ids(values: Iterable[Any]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(str(value) for value in values if value is not None))


def _by(rows: Iterable[dict[str, Any]], key: str) -> dict[str, list[dict[str, Any]]]:
    """Rows grouped by ``key`` (removed from each row), keeping the query's order."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        row = dict(row)
        grouped.setdefault(str(row.pop(key)), []).append(row)
    return grouped


def memberships(cursor, user_ids: Iterable[Any]) -> dict[str, list[dict[str, Any]]]:
    """sp_get_user_groups_for_user per user, with each membership's `assigned_at` and `assigned_by`."""
    ids = _ids(user_ids)
    if not ids:
        return {}
    cursor.execute(
        "SELECT ugm.user_id, ug.id, ug.group_hash, ug.group_name, ug.group_description,"
        " ugm.assigned_at, ugm.assigned_by"
        " FROM user_groups ug JOIN user_group_members ugm ON ug.id = ugm.user_group_id"
        " WHERE ugm.user_id IN %s AND ug.is_active = 1 AND ugm.is_active = 1"
        " ORDER BY ugm.user_id, ug.group_name, ug.id",
        [ids],
    )
    return _by(cursor.fetchall(), "user_id")


def reached_projects(cursor, user_ids: Iterable[Any]) -> dict[str, list[dict[str, Any]]]:
    """sp_get_user_accessible_projects per user that is not an active root user."""
    ids = _ids(user_ids)
    if not ids:
        return {}
    cursor.execute(
        "SELECT DISTINCT ugm.user_id, p.id, p.project_hash, p.project_name, p.project_description"
        f" {_REACHED_PROJECTS} ORDER BY ugm.user_id, p.project_name, p.id",
        [ids],
    )
    return _by(cursor.fetchall(), "user_id")


def live_projects(cursor) -> list[dict[str, Any]]:
    """sp_get_user_accessible_projects for an active root user: every live project."""
    cursor.execute(
        "SELECT p.id, p.project_hash, p.project_name, p.project_description FROM projects p"
        f" WHERE {_LIVE_PROJECT} ORDER BY p.project_name, p.id"
    )
    return [dict(row) for row in cursor.fetchall()]


def admin_project_ids(cursor, user_ids: Iterable[Any]) -> dict[str, list[str]]:
    """sp_get_admin_assigned_projects per user: project ids, by project name."""
    ids = _ids(user_ids)
    if not ids:
        return {}
    cursor.execute(
        f"SELECT DISTINCT ugm.user_id, p.id, p.project_name {_ADMIN_PROJECTS}"
        " ORDER BY ugm.user_id, p.project_name, p.id",
        [ids],
    )
    return {user_id: [row["id"] for row in rows] for user_id, rows in _by(cursor.fetchall(), "user_id").items()}


def admin_assignments(cursor, user_ids: Iterable[Any]) -> dict[str, list[dict[str, Any]]]:
    """sp_get_admin_project_assignments_with_details per user, shaped as get_admin_project_assignments_with_details."""
    ids = _ids(user_ids)
    if not ids:
        return {}
    cursor.execute(
        "SELECT DISTINCT ugm.user_id, p.id AS project_id, p.project_hash, p.project_name, p.project_description,"
        " ugpg.granted_at AS assigned_at, ugpg.granted_by AS assigned_by,"
        " ug.group_name AS access_through_group, pg.group_name AS access_through_project_group"
        f" {_ADMIN_PROJECTS} ORDER BY ugm.user_id, p.project_name, p.id, access_through_project_group",
        [ids],
    )
    grouped = _by(cursor.fetchall(), "user_id")
    for rows in grouped.values():
        for row in rows:
            row.pop("access_through_project_group")
    return grouped


def permission_names(cursor, user_ids: Iterable[Any]) -> dict[str, list[str]]:
    """sp_global_get_user_permissions per active user: permission names by category, then name."""
    ids = _ids(user_ids)
    if not ids:
        return {}
    cursor.execute(
        "SELECT DISTINCT u.id AS user_id, gp.permission_name, gp.permission_category"
        " FROM users u"
        " JOIN roles r ON u.role_id = r.id AND r.is_active = TRUE"
        " JOIN role_permission_groups rpg ON r.id = rpg.role_id AND rpg.is_active = TRUE"
        " JOIN global_permission_groups gpg ON rpg.permission_group_id = gpg.id AND gpg.is_active = TRUE"
        " JOIN global_permission_group_permissions pgp ON gpg.id = pgp.permission_group_id AND pgp.is_active = TRUE"
        " JOIN global_permissions gp ON pgp.permission_id = gp.id AND gp.is_active = TRUE"
        " WHERE u.id IN %s AND u.is_active = TRUE"
        " ORDER BY user_id, gp.permission_category, gp.permission_name",
        [ids],
    )
    return {
        user_id: [row["permission_name"] for row in rows]
        for user_id, rows in _by(cursor.fetchall(), "user_id").items()
    }


def group_project_ids(cursor, group_ids: Iterable[Any]) -> dict[str, list[str]]:
    """sp_get_projects_for_user_group per user group: the ids of the live projects it reaches."""
    ids = _ids(group_ids)
    if not ids:
        return {}
    cursor.execute(
        "SELECT DISTINCT ugpg.user_group_id, p.id, p.project_name"
        " FROM projects p"
        " JOIN project_group_members pgm ON p.id = pgm.project_id"
        " JOIN user_group_project_groups ugpg ON pgm.project_group_id = ugpg.project_group_id"
        " JOIN project_groups pg ON pg.id = ugpg.project_group_id"
        " JOIN user_groups ug ON ug.id = ugpg.user_group_id"
        f" WHERE ugpg.user_group_id IN %s AND {_LIVE_PROJECT} AND pg.is_active = 1 AND ug.is_active = 1"
        " AND pgm.is_active = 1 AND ugpg.is_active = 1"
        " ORDER BY ugpg.user_group_id, p.project_name, p.id",
        [ids],
    )
    return {
        group_id: [row["id"] for row in rows]
        for group_id, rows in _by(cursor.fetchall(), "user_group_id").items()
    }


def groups_by_project(cursor, user_id: Any, project_ids: Iterable[Any]) -> dict[str, list[dict[str, Any]]]:
    """sp_get_user_groups_in_project_by_hash for many projects: the user's groups that reach each one."""
    ids = _ids(project_ids)
    if not ids:
        return {}
    cursor.execute(
        "SELECT DISTINCT p.id AS project_id, ug.id, ug.group_hash, ug.group_name"
        " FROM user_groups ug"
        " JOIN user_group_members ugm ON ug.id = ugm.user_group_id"
        " JOIN user_group_project_groups ugpg ON ug.id = ugpg.user_group_id"
        " JOIN project_groups pg ON pg.id = ugpg.project_group_id"
        " JOIN project_group_members pgm ON pg.id = pgm.project_group_id"
        " JOIN projects p ON pgm.project_id = p.id"
        f" WHERE ugm.user_id = %s AND p.id IN %s AND {_LIVE_PROJECT}"
        " AND ug.is_active = 1 AND ugm.is_active = 1 AND ugpg.is_active = 1"
        " AND pg.is_active = 1 AND pgm.is_active = 1"
        " ORDER BY project_id, ug.group_name, ug.id",
        [str(user_id), ids],
    )
    return _by(cursor.fetchall(), "project_id")


def type_info(user_id: Any, user_hash: str, username: str, user_type: str | None, *,
              admin_projects: Iterable[str] = (), projects: Iterable[dict[str, Any]] = (),
              group_names: Iterable[str] = ()) -> dict[str, Any]:
    """The dict get_user_type_info returns for a user, built from data already read.

    The keys come in the same order: base fields and `capabilities` first, then those of the
    user's type.
    """
    info: dict[str, Any] = {
        "user_id": user_id, "user_hash": user_hash, "username": username, "user_type": user_type,
        "capabilities": [],
    }
    if user_type == "root":
        info["capabilities"] = list(ROOT_CAPABILITIES)
        info["accessible_projects"] = []
        info["user_groups"] = []
    elif user_type == "admin":
        assigned = list(admin_projects)
        info["assigned_project_ids"] = assigned
        info["accessible_projects"] = list(assigned)
        info["capabilities"] = list(ADMIN_CAPABILITIES)
        info["user_groups"] = list(group_names)
    elif user_type == "consumer":
        projects = list(projects)
        info["accessible_projects"] = [project["id"] for project in projects]
        info["accessible_projects_details"] = [
            {
                "project_id": project["id"],
                "project_hash": project["project_hash"],
                "project_name": project["project_name"],
                "project_description": project["project_description"],
            }
            for project in projects
        ]
        info["capabilities"] = list(CONSUMER_CAPABILITIES)
        info["user_groups"] = list(group_names)
    return info


def user_page_access(rows: list[dict[str, Any]], *, group_names: bool = True,
                     permission_user_ids: Iterable[Any] = ()) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Type info for every row of a user page and the global permissions of some of them.

    ``rows`` come from ``directory_page``. Up to four queries, whatever the page size. The type
    comes from the row, so a deactivated user keeps it (get_user_type_info only knew active
    users). Leave ``group_names`` off when the caller replaces `user_groups` anyway.
    """
    if not rows:
        return {}, {}
    with get_connection() as connection, connection.cursor(DictCursor) as cursor:
        admins = admin_project_ids(cursor, [row["id"] for row in rows if row["user_type"] == "admin"])
        consumers = reached_projects(cursor, [row["id"] for row in rows if row["user_type"] == "consumer"])
        names: dict[str, list[str]] = {}
        if group_names:
            grouped = memberships(cursor, [row["id"] for row in rows if row["user_type"] in ("admin", "consumer")])
            names = {user_id: [group["group_name"] for group in groups] for user_id, groups in grouped.items()}
        permissions = permission_names(cursor, permission_user_ids)
    infos = {
        str(row["id"]): type_info(
            row["id"], row["user_hash"], row["username"], row["user_type"],
            admin_projects=admins.get(str(row["id"]), ()),
            projects=consumers.get(str(row["id"]), ()),
            group_names=names.get(str(row["id"]), ()),
        )
        for row in rows
    }
    return infos, permissions


def admin_assignments_by_user(user_ids: Iterable[Any]) -> dict[str, list[dict[str, Any]]]:
    """get_admin_project_assignments_with_details for many users in one query (active admins only)."""
    ids = _ids(user_ids)
    if not ids:
        return {}
    with get_connection() as connection, connection.cursor(DictCursor) as cursor:
        return admin_assignments(cursor, ids)


@dataclass(frozen=True)
class UserAccess:
    """One user's groups, projects, type info and permissions, as the profile routes show them."""

    type_info: dict[str, Any]
    # Active memberships by group name: id, group_hash, group_name, group_description,
    # assigned_at and assigned_by.
    groups: list[dict[str, Any]]
    # sp_get_user_accessible_projects: every live project for root, else those reached through groups.
    projects: list[dict[str, Any]]
    permissions: list[str] = field(default_factory=list)
    # Group id -> the live projects it reaches (with ``group_projects=True``).
    group_projects: dict[str, list[str]] = field(default_factory=dict)
    # Project id -> the user's groups that reach it (with ``project_groups=True``).
    project_groups: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


def read_user_access(user: Any, *, permissions: bool = True, group_projects: bool = False,
                     project_groups: bool = False) -> UserAccess:
    """Everything the profile routes show about an active user, in up to six queries.

    It replaces get_user_type_info, get_user_groups_for_user, get_user_group_membership per
    group, get_user_accessible_projects, get_projects_for_user_group per group,
    get_user_groups_in_project_by_hash per project and get_user_permissions per project.
    Permissions are read only when the user reaches a project, as before.
    """
    user_id = str(user.id)
    user_type = getattr(user, "user_type", None)
    with get_connection() as connection, connection.cursor(DictCursor) as cursor:
        groups = memberships(cursor, [user_id]).get(user_id, [])
        if user_type == "root":
            projects = live_projects(cursor)
        else:
            projects = reached_projects(cursor, [user_id]).get(user_id, [])
        admin_projects = admin_project_ids(cursor, [user_id]).get(user_id, []) if user_type == "admin" else []
        names = permission_names(cursor, [user_id]).get(user_id, []) if permissions and projects else []
        projects_by_group = group_project_ids(cursor, [group["id"] for group in groups]) if group_projects else {}
        access_groups = (
            groups_by_project(cursor, user_id, [project["id"] for project in projects]) if project_groups else {}
        )
    info = type_info(
        user.id, user.user_hash, user.username, user_type,
        admin_projects=admin_projects, projects=projects,
        group_names=[group["group_name"] for group in groups],
    )
    return UserAccess(
        type_info=info, groups=groups, projects=projects, permissions=names,
        group_projects=projects_by_group, project_groups=access_groups,
    )


__all__ = [
    "ADMIN_CAPABILITIES",
    "CONSUMER_CAPABILITIES",
    "ROOT_CAPABILITIES",
    "UserAccess",
    "admin_assignments",
    "admin_assignments_by_user",
    "admin_project_ids",
    "group_project_ids",
    "groups_by_project",
    "live_projects",
    "memberships",
    "permission_names",
    "reached_projects",
    "read_user_access",
    "type_info",
    "user_page_access",
]
