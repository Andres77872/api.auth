"""User directory reads with one authorization predicate for rows and totals."""

import logging

from pymysql.cursors import DictCursor

from src.Util.admin_group_scope import PROJECT_FOOTPRINT, USER_FOOTPRINT
from src.Util.admin_scope import AdminScope, require_admin_scope
from src.Util.db.db_group_projects import NO_USER_GROUP_PROJECT, read_user_group_projects, scope_visibility
from src.Util.db_config import get_connection
from src.Util.text_search import words_predicate

logger = logging.getLogger(__name__)


_MEMBERSHIP = """
    FROM user_group_members m
    JOIN user_groups g ON g.id = m.user_group_id AND g.is_active = 1
"""
_PROJECT_LINKS = _MEMBERSHIP + """
    JOIN user_group_project_groups l ON l.user_group_id = g.id AND l.is_active = 1
    JOIN project_groups pg ON pg.id = l.project_group_id AND pg.is_active = 1
    JOIN project_group_members pm ON pm.project_group_id = pg.id AND pm.is_active = 1
    JOIN projects p ON p.id = pm.project_id AND p.is_active = 1 AND COALESCE(p.archived, 0) = 0
"""
_USER_FIELDS = "u.id, u.user_hash, u.username, u.email, u.user_type, u.created_at, u.last_login, u.is_active"
# A user search needs every word in one of these (`email` is the activated primary address).
USER_SEARCH_COLUMNS = ("u.username", "u.email", "u.user_hash")


def _group_projects(cursor, scope, group_ids):
    """`scope_project` and `default_role` per group; display only, so a failure leaves them out."""
    try:
        return read_user_group_projects(cursor, group_ids, scope_visibility(scope))
    except Exception:
        logger.warning("Group project lookup failed; listing users without scope_project", exc_info=True)
        return {}


def _group_visibility(scope):
    if scope.is_root:
        return "TRUE", []
    if not scope.project_ids:
        return "FALSE", []
    return (
        f"EXISTS (SELECT 1 FROM ({USER_FOOTPRINT}) f WHERE f.group_id = g.id)"
        f" AND NOT EXISTS (SELECT 1 FROM ({USER_FOOTPRINT}) f WHERE f.group_id = g.id AND f.project_id NOT IN %s)",
        [tuple(sorted(scope.project_ids))],
    )


def user_directory_filter(scope, *, search=None, user_type=None, group_filter=None, project_filter=None,
                      include_inactive=False, include_self=True):
    require_admin_scope(scope)
    conditions = ["TRUE" if include_inactive else "u.is_active = 1"]
    params = []
    project_scope = "TRUE" if scope.is_root else "p.id IN %s"
    project_args = [] if scope.is_root else [tuple(sorted(scope.project_ids)) or (None,)]
    reachable = _PROJECT_LINKS + " WHERE m.user_id = u.id AND m.is_active = 1 AND " + project_scope
    if not scope.is_root:
        conditions.append("u.user_type <> 'root'")
        member = f"EXISTS (SELECT 1 {reachable})"
        if include_self:
            member = "(u.id = %s OR " + member + ")"
            params.append(scope.user_id)
        conditions.append(member)
        params.extend(project_args)
    if user_type:
        conditions.append("u.user_type = %s")
        params.append(user_type)
    search_sql, search_params = words_predicate(USER_SEARCH_COLUMNS, search)
    if search_sql:
        conditions.append(search_sql)
        params.extend(search_params)
    if project_filter:
        conditions.append(f"EXISTS (SELECT 1 {reachable} AND (p.project_hash = %s OR p.project_name = %s))")
        params.extend([*project_args, project_filter, project_filter])
    if group_filter:
        visible, group_args = _group_visibility(scope)
        conditions.append(f"EXISTS (SELECT 1 {_MEMBERSHIP} WHERE m.user_id = u.id AND m.is_active = 1"
                          f" AND {visible} AND (g.group_hash = %s OR g.group_name = %s))")
        params.extend([*group_args, group_filter, group_filter])
    return " AND ".join(conditions), params


def directory_type_counts(scope: AdminScope) -> dict[str, int]:
    predicate, params = user_directory_filter(scope, include_self=False)
    with get_connection() as connection, connection.cursor(DictCursor) as cursor:
        cursor.execute(f"SELECT u.user_type, COUNT(*) AS total FROM v_users u WHERE {predicate}"
                       " GROUP BY u.user_type", params)
        return {row["user_type"]: row["total"] for row in cursor.fetchall()}


def directory_page(scope: AdminScope, *, limit, offset=0, sort_by="username", sort_order="asc",
                   search=None, user_type=None, group_filter=None, project_filter=None,
                   include_inactive=False, include_self=True, groups=False, projects=False):
    predicate, params = user_directory_filter(
        scope, search=search, user_type=user_type, group_filter=group_filter,
        project_filter=project_filter, include_inactive=include_inactive, include_self=include_self,
    )
    order = sort_by if sort_by in {"username", "created_at", "email", "user_type", "last_login"} else "username"
    direction = "DESC" if str(sort_order).lower() == "desc" else "ASC"
    with get_connection() as connection, connection.cursor(DictCursor) as cursor:
        cursor.execute(f"SELECT COUNT(*) AS total FROM v_users u WHERE {predicate}", params)
        total = cursor.fetchone()["total"]
        if not limit or not total:
            return [], total
        cursor.execute(f"SELECT {_USER_FIELDS} FROM v_users u WHERE {predicate}"
                       f" ORDER BY u.{order} {direction}, u.id {direction} LIMIT %s OFFSET %s",
                       [*params, limit, offset])
        rows = list(cursor.fetchall())
        by_id = {row["id"]: row for row in rows}
        if not rows:
            return rows, total
        if groups:
            visible, group_args = _group_visibility(scope)
            cursor.execute(f"SELECT m.user_id, g.id AS group_id, g.group_hash, g.group_name, g.group_description,"
                           f" m.assigned_at {_MEMBERSHIP} WHERE m.is_active = 1 AND m.user_id IN %s AND {visible}"
                           " ORDER BY g.group_name, g.id", [tuple(by_id), *group_args])
            memberships = list(cursor.fetchall())
            group_projects = _group_projects(cursor, scope, [group["group_id"] for group in memberships])
            for group in memberships:
                group.update(group_projects.get(str(group.pop("group_id")), NO_USER_GROUP_PROJECT))
                by_id[group.pop("user_id")].setdefault("groups", []).append(group)
        if projects:
            project_name = "pg.group_name"
            project_scope = ""
            args = [tuple(by_id)]
            if not scope.is_root:
                ids = tuple(sorted(scope.project_ids)) or (None,)
                project_name = (f"CASE WHEN NOT EXISTS (SELECT 1 FROM ({PROJECT_FOOTPRINT}) f"
                                " WHERE f.group_id = pg.id AND f.project_id NOT IN %s) THEN pg.group_name END")
                project_scope = " AND p.id IN %s"
                args = [ids, tuple(by_id), ids]
            cursor.execute(f"SELECT DISTINCT m.user_id, p.project_hash, p.project_name, {project_name} AS project_group"
                           f" {_PROJECT_LINKS} WHERE m.is_active = 1 AND m.user_id IN %s{project_scope}"
                           " ORDER BY m.user_id, p.project_name, p.project_hash", args)
            for project in cursor.fetchall():
                by_id[project.pop("user_id")].setdefault("projects", []).append(project)
    return rows, total
