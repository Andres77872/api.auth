"""Group membership reads for a whole page, in one query each.

The group routes used to read one group, member or user at a time: ``member_count`` read
every member of each listed group, ``project_count`` the projects of each project group, a
member page the whole group, and an admin's scope check cost one or two queries per member.
These readers answer for every row of a page at once.

Admin scope follows ``src.Util.admin_scope.user_in_scope``. Root sees every user. An admin sees
itself and the non-root users who reach one of its projects through the group chain, read as
``sp_get_user_accessible_projects`` reads it for a non-root user. Nobody else sees anyone.

Errors raise ``DatabaseError`` (a 500), never an empty result.
"""

from typing import Any, Dict, Iterable, List, Tuple

from pymysql.cursors import Cursor

# Called through the module so the borrowed group-transaction connection and the test
# doubles that patch db_config.get_connection both apply here.
from src.Util import db_config
from src.Util.admin_scope import ADMIN_USER_TYPE
from src.Util.db_error_wrapper import handle_db_operation
from src.Util.Models import User

# A user ``{user}`` reaches one of the projects bound to the ``IN %s`` parameter through an
# active membership, user group, grant, project group and project-group membership, to an
# active, non-archived project.
_REACHES_PROJECTS = """EXISTS (
    SELECT 1 FROM user_group_members rm
    JOIN user_groups rg ON rg.id = rm.user_group_id AND rg.is_active = 1
    JOIN user_group_project_groups rl ON rl.user_group_id = rg.id AND rl.is_active = 1
    JOIN project_groups rpg ON rpg.id = rl.project_group_id AND rpg.is_active = 1
    JOIN project_group_members rpm ON rpm.project_group_id = rpg.id AND rpm.is_active = 1
    JOIN projects rp ON rp.id = rpm.project_id AND rp.is_active = 1 AND COALESCE(rp.archived, 0) = 0
    WHERE rm.user_id = {user}.id AND rm.is_active = 1 AND rp.id IN %s
)"""

# The members ``sp_get_users_in_group`` returns: active users with an active membership.
_GROUP_MEMBERS = """
    FROM user_group_members m
    JOIN {users} u ON u.id = m.user_id
    WHERE m.is_active = 1 AND u.is_active = 1
"""


def _ids(values: Iterable[Any]) -> tuple:
    return tuple(dict.fromkeys(str(value) for value in values if value is not None))


def _projects(project_ids: Iterable[Any]) -> tuple:
    # ``IN (NULL)`` matches nothing, so an admin without projects reaches nobody.
    return tuple(sorted(str(project_id) for project_id in project_ids)) or (None,)


def user_scope_predicate(scope, user: str = "u") -> Tuple[str, List[Any]]:
    """SQL keeping the users ``user_in_scope(scope, ...)`` accepts, and its parameters.

    ``user`` is the alias of a ``users`` (or ``v_users``) row.
    """
    if scope.is_root:
        return "TRUE", []
    if scope.user_type != ADMIN_USER_TYPE:
        return "FALSE", []
    reaches = _REACHES_PROJECTS.format(user=user)
    return (f"({user}.id = %s OR ({user}.user_type <> 'root' AND {reaches}))",
            [scope.user_id, _projects(scope.project_ids)])


def _read(operation, context: str):
    def _run():
        with db_config.get_connection() as connection:
            with connection.cursor(Cursor) as cursor:
                return operation(cursor)

    return handle_db_operation(_run, error_context=context)


def users_reaching_projects(user_ids: Iterable[Any], project_ids: Iterable[Any]) -> frozenset:
    """The ids (as strings) among ``user_ids`` that reach one of ``project_ids``."""
    ids = _ids(user_ids)
    if not ids:
        return frozenset()

    def _query(cursor):
        cursor.execute(f"SELECT u.id FROM users u WHERE u.id IN %s AND {_REACHES_PROJECTS.format(user='u')}",
                       [ids, _projects(project_ids)])
        return frozenset(str(row[0]) for row in cursor.fetchall())

    return _read(_query, "users_reaching_projects")


def user_group_member_counts(group_ids: Iterable[Any], scope) -> Dict[str, int]:
    """User group id -> how many of its members the caller sees.

    The same count as ``len(visible_users(get_users_in_group(group_id)))``. Groups without
    visible members are left out.
    """
    ids = _ids(group_ids)
    if not ids:
        return {}
    visible, params = user_scope_predicate(scope)

    def _query(cursor):
        cursor.execute(
            "SELECT m.user_group_id, COUNT(*)" + _GROUP_MEMBERS.format(users="users")
            + f" AND m.user_group_id IN %s AND {visible} GROUP BY m.user_group_id",
            [ids, *params],
        )
        return {str(group_id): int(total) for group_id, total in cursor.fetchall()}

    return _read(_query, "user_group_member_counts")


def user_group_members_page(group_id: Any, scope, *, limit: int, offset: int = 0) -> Tuple[List[User], int]:
    """One page of a user group's members the caller sees, by username, and how many there are.

    Rows and order match ``visible_users(get_users_in_group(group_id))`` cut at
    ``[offset:offset + limit]``; ties fall back to the user id. Each user carries
    ``assigned_at``, when the membership was last (re)activated.
    """
    visible, params = user_scope_predicate(scope)
    source = _GROUP_MEMBERS.format(users="v_users") + f" AND m.user_group_id = %s AND {visible}"
    args = [str(group_id), *params]

    def _query(cursor):
        cursor.execute("SELECT COUNT(*)" + source, args)
        total = int(cursor.fetchone()[0])
        if not total or offset >= total:
            return [], total
        cursor.execute(
            "SELECT u.id, u.user_hash, u.username, u.email, u.user_type, u.created_at, u.updated_at,"
            " u.is_active, m.assigned_at" + source + " ORDER BY u.username ASC, u.id ASC LIMIT %s OFFSET %s",
            [*args, limit, offset],
        )
        members = []
        for row in cursor.fetchall():
            member = User(id=row[0], user_hash=row[1], username=row[2], email=row[3], password_hash="",
                          user_type=row[4], created_at=row[5], updated_at=row[6], last_login=None,
                          is_active=bool(row[7]))
            member.assigned_at = row[8]
            members.append(member)
        return members, total

    return _read(_query, f"user_group_members_page(group_id={group_id})")


def project_group_project_counts(group_ids: Iterable[Any]) -> Dict[str, int]:
    """Project group id -> its active, non-archived projects, as ``get_projects_in_group`` lists them.

    Groups without such projects are left out.
    """
    ids = _ids(group_ids)
    if not ids:
        return {}

    def _query(cursor):
        cursor.execute(
            "SELECT pgm.project_group_id, COUNT(*) FROM project_group_members pgm"
            " JOIN projects p ON p.id = pgm.project_id"
            " WHERE pgm.project_group_id IN %s AND pgm.is_active = 1"
            " AND p.is_active = 1 AND COALESCE(p.archived, 0) = 0"
            " GROUP BY pgm.project_group_id",
            [ids],
        )
        return {str(group_id): int(total) for group_id, total in cursor.fetchall()}

    return _read(_query, "project_group_project_counts")


def user_groups_of_users(user_ids: Iterable[Any]) -> Dict[str, List[Tuple[str, str]]]:
    """User id -> ``(group id, group name)`` of its active groups, by name.

    The groups ``get_user_groups_for_user`` returns for each user. Users without groups are
    left out.
    """
    ids = _ids(user_ids)
    if not ids:
        return {}

    def _query(cursor):
        cursor.execute(
            "SELECT m.user_id, g.id, g.group_name FROM user_group_members m"
            " JOIN user_groups g ON g.id = m.user_group_id"
            " WHERE m.user_id IN %s AND m.is_active = 1 AND g.is_active = 1"
            " ORDER BY m.user_id, g.group_name ASC, g.id ASC",
            [ids],
        )
        groups: Dict[str, List[Tuple[str, str]]] = {}
        for user_id, group_id, group_name in cursor.fetchall():
            groups.setdefault(str(user_id), []).append((str(group_id), group_name))
        return groups

    return _read(_query, "user_groups_of_users")
