"""
Enhanced Multi-Project Authentication - Project Database Operations

This module handles all project-related database operations including:
- Project management (create, read, update, delete)
- Project search and statistics
- Project group management
- Default group creation
"""

import secrets
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.Util.Models import Project
from src.Util.db_config import get_connection
from src.Util.uuid_generator import generate_project_id, generate_user_group_id, generate_project_group_id, generate_project_group_member_id
from src.Util.db_error_wrapper import handle_db_operation
from src.Util.error_handler import mask_uuid
from src.Util.text_search import words_predicate


# =================== PROJECT MANAGEMENT ===================

def _project_from_row(row) -> Project:
    """Map project stored-procedure rows using the canonical SQL column order.

    Canonical project lookup/list procedures return:
    id, project_hash, project_name, project_description, project_created,
    updated_at, owner_id, archived, is_active.

    Older search procedures may return only:
    id, project_hash, project_name, project_description, project_created,
    is_active.
    """
    if len(row) >= 9:
        return Project(
            id=row[0],
            project_hash=row[1],
            project_name=row[2],
            project_description=row[3],
            project_created=row[4],
            updated_at=row[5],
            archived=bool(row[7]) if row[7] is not None else False,
            is_active=bool(row[8]),
        )

    return Project(
        id=row[0],
        project_hash=row[1],
        project_name=row[2],
        project_description=row[3],
        project_created=row[4],
        is_active=bool(row[5]) if len(row) > 5 else True,
        archived=False,
    )


def create_project(project_name: str, project_description: str = None, created_by: str = None, owner_id: str = None) -> Project:
    """
    Create a new project/application with RBAC initialization.
    
    Args:
        project_name: Unique project name
        project_description: Project description (optional)
        created_by: User ID of creator
        owner_id: User ID of project owner (defaults to created_by if not provided)
        
    Returns:
        Created Project object
        
    Raises:
        ConflictError: If project name already exists
        DatabaseError: On database operation errors
    """
    def _create():
        project_hash = secrets.token_hex(32).upper()
        project_id = generate_project_id()
        # Default owner_id to created_by if not provided
        effective_owner_id = owner_id if owner_id else created_by
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_create_project', [project_id, project_hash, project_name, project_description, created_by, effective_owner_id])
            con.commit()

            create_default_groups(project_id)

            return Project(
                id=project_id,
                project_hash=project_hash,
                project_name=project_name,
                project_description=project_description,
                project_created=datetime.now(),
                is_active=True
            )
    
    return handle_db_operation(
        _create,
        error_context=f"create_project(project_name='{project_name}')"
    )


def get_project_by_hash(project_hash: str) -> Optional[Project]:
    """
    Get project by project hash.
    
    Args:
        project_hash: Project hash to lookup
        
    Returns:
        Project object or None if not found
        
    Raises:
        DatabaseError: On database operation errors
    """
    def _get():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_get_project_by_hash', [project_hash])
            result = cur.fetchone()
            if result:
                return _project_from_row(result)
            return None
    
    return handle_db_operation(
        _get,
        error_context=f"get_project_by_hash(project_hash='{mask_uuid(project_hash)}')"
    )


def get_project_by_id(project_id: str) -> Optional[Project]:
    """
    Get project by project ID.
    
    Args:
        project_id: Project ID to lookup
        
    Returns:
        Project object or None if not found
        
    Raises:
        DatabaseError: On database operation errors
    """
    def _get():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_get_project_by_id', [project_id])
            result = cur.fetchone()
            if result:
                return _project_from_row(result)
            return None
    
    return handle_db_operation(
        _get,
        error_context=f"get_project_by_id(project_id={project_id})"
    )


def list_all_projects(
    limit: int = 100, 
    offset: int = 0,
    sort_by: str = 'project_created',
    sort_order: str = 'DESC',
    search: str = None,
    include_archived: bool = False
) -> List[Project]:
    """
    List all active projects with pagination, sorting, and filtering.
    
    Args:
        limit: Maximum results to return
        offset: Offset for pagination
        sort_by: Column to sort by ('project_name', 'updated_at', 'project_created')
        sort_order: Sort direction ('ASC' or 'DESC')
        search: Search term to filter by name or description
        include_archived: If True, include archived projects
        
    Returns:
        List of Project objects
        
    Raises:
        DatabaseError: On database operation errors
    """
    def _list():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_list_all_projects', [
                limit, 
                offset, 
                sort_by, 
                sort_order, 
                search, 
                include_archived
            ])
            results = []
            for row in cur.fetchall():
                results.append(_project_from_row(row))
            return results
    
    return handle_db_operation(
        _list,
        error_context=f"list_all_projects(limit={limit}, offset={offset}, sort_by={sort_by})"
    )


# `GET /projects` sort fields and the column each one orders by.
PROJECT_SORT_FIELDS = {"name": "p.project_name", "created_at": "p.project_created"}
# What a `GET /projects` search word must appear in (one of them).
PROJECT_SEARCH_COLUMNS = ("p.project_name", "p.project_description", "p.project_hash")


def project_page(
    project_ids: Optional[Iterable[Any]],
    limit: int,
    offset: int,
    sort_by: str = "name",
    sort_order: str = "asc",
    search: Optional[str] = None,
) -> Tuple[List[Project], int]:
    """One page of active, non-archived projects, plus the number of matches.

    ``project_ids`` limits the page to those projects; ``None`` means every project. Filtering
    happens in SQL before LIMIT/OFFSET and the count uses the same predicate, so the total
    describes the filtered list.

    - ``search``: every word must appear in the project's name, description or hash.
      Case-insensitive; ``%`` and ``_`` are literal.
    - ``sort_by``: a ``PROJECT_SORT_FIELDS`` key. Ties fall back to the project id in the same
      direction, so pages never overlap.
    - ``sort_order``: ``desc`` (case-insensitive) for descending, anything else ascending.
    """
    if sort_by not in PROJECT_SORT_FIELDS:
        raise ValueError(f"Unknown project sort field: {sort_by}")
    ids = None if project_ids is None else sorted({str(project_id) for project_id in project_ids})
    if ids is not None and not ids:
        return [], 0

    predicate = "p.is_active = 1 AND (p.archived = FALSE OR p.archived IS NULL)"
    params: List[Any] = []
    if ids is not None:
        predicate += f" AND p.id IN ({','.join(['%s'] * len(ids))})"
        params.extend(ids)
    search_sql, search_params = words_predicate(PROJECT_SEARCH_COLUMNS, search)
    if search_sql:
        predicate += f" AND {search_sql}"
        params.extend(search_params)
    direction = "DESC" if str(sort_order).lower() == "desc" else "ASC"
    source = f"FROM projects p WHERE {predicate}"

    def _page():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(f"SELECT COUNT(*) {source}", params)
            total = cur.fetchone()[0]
            if offset >= total:
                return [], total
            cur.execute(
                "SELECT p.id, p.project_hash, p.project_name, p.project_description, p.project_created,"
                f" p.updated_at, p.owner_id, p.archived, p.is_active {source}"
                f" ORDER BY {PROJECT_SORT_FIELDS[sort_by]} {direction}, p.id {direction}"
                " LIMIT %s OFFSET %s",
                [*params, limit, offset],
            )
            return [_project_from_row(row) for row in cur.fetchall()], total

    return handle_db_operation(
        _page,
        error_context=f"project_page(limit={limit}, offset={offset}, sort_by={sort_by})"
    )


def count_projects(include_archived: bool = False) -> int:
    """
    Count total number of active projects.
    
    Args:
        include_archived: If True, include archived projects in count
    
    Returns:
        Count of active projects
        
    Raises:
        DatabaseError: On database operation errors
    """
    def _count():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_count_projects', [include_archived])
            return cur.fetchone()[0]
    
    return handle_db_operation(
        _count,
        error_context=f"count_projects(include_archived={include_archived})"
    )


def update_project(project_id: str, project_name: str = None, project_description: str = None,
                   updated_by: str = None) -> Optional[Project]:
    """
    Update project information.
    
    Args:
        project_id: Project ID to update
        project_name: New project name (optional)
        project_description: New description (optional)
        updated_by: User ID who performed update
        
    Returns:
        Updated Project object or None if no fields provided
        
    Raises:
        ConflictError: If project name already exists
        DatabaseError: On database operation errors
    """
    if not project_name and project_description is None:
        from src.Util.error_handler import ValidationError, ErrorCode
        raise ValidationError(
            message="At least one field must be provided to update",
            error_code=ErrorCode.INVALID_INPUT,
            details={"project_id": project_id}
        )
    
    def _update():
        with get_connection() as con:
            cur = con.cursor()
            
            # Use stored procedure for update (sp_update_project uses COALESCE for NULL params)
            cur.callproc('sp_update_project', [project_id, project_name, project_description])
            
            # Get the result
            result = cur.fetchone()
            rows_affected = result[0] if result else 0
            
            if rows_affected > 0:
                con.commit()
                return get_project_by_id(project_id)
            else:
                from src.Util.error_handler import NotFoundError, ErrorCode
                raise NotFoundError(
                    message=f"Project not found: {project_id}",
                    error_code=ErrorCode.PROJECT_NOT_FOUND
                )
    
    return handle_db_operation(
        _update,
        error_context=f"update_project(project_id={project_id}, project_name='{project_name}')"
    )


def delete_project(project_id: str, deleted_by: str = None) -> bool:
    """
    Soft delete a project and all related data.
    
    Args:
        project_id: Project ID to delete
        deleted_by: User ID who performed deletion
        
    Returns:
        True if deleted successfully
        
    Raises:
        NotFoundError: If project not found
        DatabaseError: On database operation errors
    """
    def _delete():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_delete_project', [project_id, deleted_by])
            con.commit()
            return True
    
    return handle_db_operation(
        _delete,
        error_context=f"delete_project(project_id={project_id})"
    )


def search_projects(search_term: str, limit: int = 50) -> List[Project]:
    """
    Search projects by name or description.
    
    Args:
        search_term: Search query to match against project name/description
        limit: Maximum number of results to return
        
    Returns:
        List of matching projects
        
    Raises:
        ValidationError: If search_term is empty or invalid
        DatabaseError: On database operation errors
    """
    from src.Util.error_handler import ValidationError, ErrorCode
    
    if not search_term or not search_term.strip():
        raise ValidationError(
            message="Search term cannot be empty",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"field": "search_term"}
        )
    
    def _search():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_search_projects', [search_term, limit])
            results = []
            for row in cur.fetchall():
                results.append(_project_from_row(row))

            return results
    
    return handle_db_operation(
        _search,
        error_context=f"search_projects(search_term='{search_term[:50]}...', limit={limit})"
    )


def get_project_stats(project_id: str) -> dict:
    """Read canonical project-info, access-count and group-distribution result sets.

    The procedure reports access counts and group distribution. Session counts
    come from the Redis session analytics endpoint.
    """
    def _get_stats():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_get_project_statistics', [project_id])
            cur.fetchall()  # First result is project metadata, not a user count.
            if not cur.nextset():
                raise RuntimeError("Project statistics omitted its access-count result")
            access = cur.fetchone()
            if access is None or len(access) < 3:
                raise RuntimeError("Project statistics returned invalid access counts")
            if not cur.nextset():
                raise RuntimeError("Project statistics omitted its group distribution")
            distribution = {row[0]: int(row[1]) for row in cur.fetchall()}
            while cur.nextset():
                pass
            return {
                "total_users": int(access[0]),
                "total_groups": int(access[1]),
                "total_project_groups": int(access[2]),
                "group_distribution": distribution,
            }

    return handle_db_operation(
        _get_stats,
        error_context=f"get_project_stats(project_id={project_id})"
    )


def get_project_members_page(
    project_id: str,
    limit: int = 50,
    offset: int = 0,
    user_type: Optional[str] = None,
    *, include_root: bool = True,
) -> Tuple[List[Dict[str, Any]], int]:
    """Get paginated project members through the DB layer."""
    def _get() -> Tuple[List[Dict[str, Any]], int]:
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_get_project_members_paginated_scoped', [project_id, user_type, limit, offset, include_root])

            members = []
            for row in cur.fetchall():
                members.append({
                    "user_id": row[0],
                    "user_hash": row[1],
                    "username": row[2],
                    "email": row[3],
                    "user_type": row[4],
                    "is_active": bool(row[5]),
                    "created_at": row[6],
                    "granted_at": row[7],
                    "granted_by": row[8],
                })

            total_count = 0
            if cur.nextset():
                count_row = cur.fetchone()
                total_count = count_row[0] if count_row else 0

            while cur.nextset():
                pass

            return members, total_count

    return handle_db_operation(
        _get,
        error_context=(
            f"get_project_members_page(project_id={project_id}, limit={limit}, offset={offset}, user_type={user_type})"
        )
    )


# =================== PROJECT GROUP MANAGEMENT ===================

def create_default_groups(project_id: str):
    """
    Create default groups for a new project using the "Groups of Groups" architecture.

    The access model follows: User → User Group → Project Group → Project
    
    This function will:
    1. Create a default project group for this project in `project_groups`
    2. Link the project to the project group via `project_group_members`
    3. Create three default user groups (`admin`, `user`, `readonly`) in `user_groups`
    4. Link user groups to the project group via `user_group_project_groups`
       
    Args:
        project_id: Project ID to create default groups for
        
    Raises:
        DatabaseError: On database operation errors
    """
    def _create_defaults():
        default_user_groups = [
            ("admin", "Project administrators"),
            ("user", "Regular users"),
            ("readonly", "Read-only users"),
        ]
        with get_connection() as con:
            cur = con.cursor()

            # Step 1: Create a default project group for this project.
            # Use a deterministic ID so re-runs are truly idempotent.
            project_group_id = f"pg-default-{project_id}"
            project_group_name = f"default_{project_id}"
            cur.execute(
                """
                INSERT INTO project_groups (id, group_hash, group_name, group_description, scope_project_id, created_at, is_active)
                VALUES (%s, %s, %s, %s, %s, NOW(), 1)
                ON DUPLICATE KEY UPDATE is_active = 1, updated_at = NOW()
                """,
                [project_group_id, f"PG-{secrets.token_hex(16).upper()}", project_group_name, f"Default project group for {project_id}", project_id],
            )

            # Step 2: Add the project to the project group via project_group_members
            pgm_id = f"pgm-default-{project_id}"
            cur.execute(
                """
                INSERT INTO project_group_members (id, project_id, project_group_id, assigned_at, is_active)
                VALUES (%s, %s, %s, NOW(), 1)
                ON DUPLICATE KEY UPDATE is_active = 1, assigned_at = NOW()
                """,
                [pgm_id, project_id, project_group_id],
            )

            # Step 3: Create user groups and link them to the project group
            for base_name, description in default_user_groups:
                # Build a globally unique group name
                group_name = f"{base_name}_{project_id}"
                # Use deterministic IDs for idempotency
                group_id = f"ug-default-{base_name}-{project_id}"

                # Insert user group
                cur.execute(
                    """
                    INSERT INTO user_groups (id, group_hash, group_name, group_description, scope_project_id, created_at, is_active)
                    VALUES (%s, %s, %s, %s, %s, NOW(), 1)
                    ON DUPLICATE KEY UPDATE is_active = 1, updated_at = NOW()
                    """,
                    [group_id, f"UG-{secrets.token_hex(16).upper()}", group_name, description, project_id],
                )

                # Step 4: Link user group to project group via user_group_project_groups
                ugpg_id = f"ugpg-default-{base_name}-{project_id}"
                cur.execute(
                    """
                    INSERT INTO user_group_project_groups (id, user_group_id, project_group_id, granted_at, is_active)
                    VALUES (%s, %s, %s, NOW(), 1)
                    ON DUPLICATE KEY UPDATE is_active = 1, granted_at = NOW()
                    """,
                    [ugpg_id, group_id, project_group_id],
                )

            con.commit()
    
    return handle_db_operation(
        _create_defaults,
        error_context=f"create_default_groups(project_id={project_id})"
    )
