"""The project each group belongs to, so responses can name groups without internal ids.

Groups carry ``scope_project_id``, their administrative project (schemas/docs/README.md, "Group
administration scope"). The stored procedures that read groups do not return it, so routes look
the projects up here, in one query per response, instead of changing those procedures.

A project's default groups are named after its internal id: ``admin_``, ``user_`` and
``readonly_`` for its user groups and ``default_`` for its project group (``create_default_groups``
in db_projects.py). Admin scope is granted by that name
(``ug.group_name = CONCAT('admin_', p.id)`` in sp_get_admin_assigned_projects), so the comparison
runs in MySQL, under the same collation. A default group without a binding gets the project its
name refers to.

Each result maps a group id to the fields a group response gains: ``scope_project`` (hash, name
and description, never the internal id) plus ``default_role`` for user groups or
``is_project_default`` for project groups. Groups without a project, or whose project the caller
may not see, are left out; callers fall back to ``NO_USER_GROUP_PROJECT`` /
``NO_PROJECT_GROUP_PROJECT``.
"""

import logging
from typing import Any, Callable, Dict, Iterable, Optional

from pymysql.cursors import DictCursor

# Called through the module so the borrowed group-transaction connection and the test
# doubles that patch db_config.get_connection both apply here.
from src.Util import db_config

logger = logging.getLogger(__name__)

Visibility = Optional[Callable[[str], bool]]

NO_USER_GROUP_PROJECT: Dict[str, Any] = {"scope_project": None, "default_role": None}
NO_PROJECT_GROUP_PROJECT: Dict[str, Any] = {"scope_project": None, "is_project_default": None}

# SQL fragments over a group ``g`` (user_groups or project_groups) and its project ``p``, shared
# with the group list queries (``scoped_group_page`` in admin_group_scope.py) so lists filter and
# sort by the same project the responses report.

# The id of the project a group belongs to: its binding or, for a default group without one, the
# project its name refers to.
GROUP_PROJECT_ID = {
    "user": """COALESCE(
        g.scope_project_id,
        CASE WHEN SUBSTRING_INDEX(g.group_name, '_', 1) IN ('admin', 'user', 'readonly')
             THEN SUBSTRING(g.group_name, LOCATE('_', g.group_name) + 1) END
    )""",
    "project": """COALESCE(
        g.scope_project_id,
        CASE WHEN SUBSTRING_INDEX(g.group_name, '_', 1) = 'default'
             THEN SUBSTRING(g.group_name, LOCATE('_', g.group_name) + 1) END
    )""",
}

# A user group's role among its project's default groups, or NULL.
DEFAULT_ROLE = """CASE
        WHEN g.group_name = CONCAT('admin_', p.id) THEN 'admin'
        WHEN g.group_name = CONCAT('user_', p.id) THEN 'user'
        WHEN g.group_name = CONCAT('readonly_', p.id) THEN 'readonly'
    END"""

# Whether ``g`` is one of ``p``'s default groups (false when ``p`` is NULL).
DEFAULT_GROUP = {
    "user": f"({DEFAULT_ROLE}) IS NOT NULL",
    "project": "COALESCE(g.group_name = CONCAT('default_', p.id), FALSE)",
}

_USER_GROUP_PROJECTS = f"""
    SELECT g.id AS group_id, p.id AS project_id,
           p.project_hash, p.project_name, p.project_description,
           {DEFAULT_ROLE} AS default_role
    FROM user_groups g
    JOIN projects p ON p.id = {GROUP_PROJECT_ID["user"]}
    WHERE g.id IN %s
"""

_PROJECT_GROUP_PROJECTS = f"""
    SELECT g.id AS group_id, p.id AS project_id,
           p.project_hash, p.project_name, p.project_description,
           g.group_name = CONCAT('default_', p.id) AS is_project_default
    FROM project_groups g
    JOIN projects p ON p.id = {GROUP_PROJECT_ID["project"]}
    WHERE g.id IN %s
"""


def scope_visibility(scope) -> Visibility:
    """Which projects a caller may see named: every project for root, else its admin scope."""
    return None if scope.is_root else scope.allows_project


def _group_ids(group_ids: Iterable[Any]) -> tuple:
    return tuple(dict.fromkeys(str(group_id) for group_id in group_ids if group_id))


def _scope_project(row) -> Dict[str, Any]:
    return {
        "project_hash": row["project_hash"],
        "project_name": row["project_name"],
        "project_description": row["project_description"],
    }


def _read(cursor, query: str, group_ids: Iterable[Any], visible: Visibility, flag: Callable):
    ids = _group_ids(group_ids)
    if not ids:
        return {}
    cursor.execute(query, (ids,))
    found = {}
    for row in cursor.fetchall():
        if visible is not None and not visible(str(row["project_id"])):
            continue
        found[str(row["group_id"])] = {"scope_project": _scope_project(row), **flag(row)}
    return found


def read_user_group_projects(cursor, group_ids: Iterable[Any], visible: Visibility = None) -> Dict[str, dict]:
    """With an open DictCursor: user group id -> ``scope_project`` and ``default_role``."""
    return _read(cursor, _USER_GROUP_PROJECTS, group_ids, visible,
                 lambda row: {"default_role": row["default_role"]})


def read_project_group_projects(cursor, group_ids: Iterable[Any], visible: Visibility = None) -> Dict[str, dict]:
    """With an open DictCursor: project group id -> ``scope_project`` and ``is_project_default``."""
    return _read(cursor, _PROJECT_GROUP_PROJECTS, group_ids, visible,
                 lambda row: {"is_project_default": bool(row["is_project_default"])})


def _lookup(reader, group_ids: Iterable[Any], visible: Visibility) -> Dict[str, dict]:
    if not _group_ids(group_ids):
        return {}
    try:
        with db_config.get_connection() as connection:
            with connection.cursor(DictCursor) as cursor:
                return reader(cursor, group_ids, visible)
    except Exception:
        # Display fields only: a failed lookup leaves the groups unnamed instead of failing
        # the request (for example on a database that predates scope_project_id).
        logger.warning("Group project lookup failed; responding without scope_project", exc_info=True)
        return {}


def user_group_projects(group_ids: Iterable[Any], visible: Visibility = None) -> Dict[str, dict]:
    """User group id -> ``scope_project`` and ``default_role``, in one query."""
    return _lookup(read_user_group_projects, list(group_ids), visible)


def project_group_projects(group_ids: Iterable[Any], visible: Visibility = None) -> Dict[str, dict]:
    """Project group id -> ``scope_project`` and ``is_project_default``, in one query."""
    return _lookup(read_project_group_projects, list(group_ids), visible)
