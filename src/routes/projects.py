"""
Project Management Routes

Handles project CRUD operations and project-related queries
for the group-based multi-project authentication system.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Request, HTTPException, Depends, Query, Path, Form, Body
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel

from src.Util.Models import (
    ListProjectsResponse, CreateProjectResponse, ProjectDetailsResponse,
    UpdateProjectResponse, DeleteProjectResponse, ProjectAccessInfo,
    ProjectInfo, PaginationInfo, ListUserGroupsResponse, AdminUserGroupInfo
)
from src.Util.security import HTTPBearerOrCookie
from src.Util.error_handler import (
    AuthenticationError, AuthorizationError, ValidationError,
    NotFoundError, InternalError, FeatureNotImplementedError, ErrorCode
)
from src.Util.activity_logger import ActivityLogger, ActivityType, get_recent_activity, count_activity_logs
from src.Util.db import (
    validate_session, get_user_by_hash,
    create_project, get_project_by_hash, project_page,
    update_project, delete_project,
    get_project_stats, get_user_accessible_projects,
    get_project_members_page,
    get_user_groups_for_user,
    # Group-project management
    get_user_groups_for_project,
    # Project groups for groups-of-groups architecture
    get_project_groups_for_project,
)
from src.Util.admin_group_scope import groups_in_scope
from src.Util.admin_scope import AdminScope, resolve_admin_scope, require_project_in_scope
from src.Util.text_search import MAX_SEARCH_LENGTH, MAX_SEARCH_WORDS, search_words
from src.Util.db.db_group_members import user_groups_of_users
from src.Util.db.db_group_projects import (
    NO_PROJECT_GROUP_PROJECT, NO_USER_GROUP_PROJECT, project_group_projects, scope_visibility,
    user_group_projects,
)

# Configure logging
logger = logging.getLogger(__name__)

# Initialize router and security
router = APIRouter(prefix="/projects", tags=["Project Management"])
security = HTTPBearerOrCookie()


# Note: All request endpoints use Form data instead of JSON/Pydantic models for consistency
# Response models below use Pydantic for type safety

class ProjectMembersResponse(BaseModel):
    """Response model for project members"""
    success: bool
    message: Optional[str] = None
    project: Optional[ProjectInfo] = None
    members: List[Dict[str, Any]] = []
    pagination: Optional[PaginationInfo] = None
    statistics: Optional[Dict[str, Any]] = None


def _require_admin_caller(session_data, message: str) -> AdminScope:
    """Resolve the caller's project admin scope, rejecting callers that have none.

    Only root users (every project) and admin users (their assigned projects) have one.
    Session permission names do not count: a consumer holding ``admin`` or
    ``manage_users`` through a global role is refused here.
    """
    scope = resolve_admin_scope(session_data.user_id)
    if not scope.is_admin:
        raise AuthorizationError(
            message=message,
            error_code=ErrorCode.INSUFFICIENT_PERMISSIONS,
            details={"required_user_types": ["root", "admin"]}
        )
    return scope


PROJECT_SEARCH_DOC = (
    f"Words separated by spaces (up to {MAX_SEARCH_WORDS}; at most {MAX_SEARCH_LENGTH} characters). Every word "
    "must appear, case-insensitively, in the project's name, description or `project_hash`; `%` and `_` are "
    "literal. A blank value lists every project."
)


@router.get("", response_model=ListProjectsResponse)
async def list_projects(
        limit: int = Query(10, ge=1, le=500, description="Maximum number of projects to return (1-500)."),
        offset: int = Query(0, ge=0, description="Number of matching projects to skip."),
        search: Optional[str] = Query(None, max_length=MAX_SEARCH_LENGTH, description=PROJECT_SEARCH_DOC),
        sort_by: Optional[Literal["name", "created_at"]] = Query(None, description=(
            "`name` or `created_at`. Omitted: `created_at` for root callers without a search, `name` otherwise."
        )),
        sort_order: Optional[str] = Query(None, description=(
            "`desc` (case-insensitive) for descending; any other value sorts ascending. "
            "Omitted: `desc` for `created_at`, `asc` for `name`."
        )),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> ListProjectsResponse:
    """
    List the projects the caller can see, one page at a time.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); any user type.
    - Root users see all active, non-archived projects (`user_access_level: "admin"`,
      `access_level: "admin_access"`).
    - Admin users see only the active, non-archived projects they are assigned to administer
      (`user_access_level: "admin"`, `access_level: "admin_access"`).
    - Everyone else, including consumers whose global role grants the `admin` permission, sees only the
      active, non-archived projects reachable through their user groups (user → user group → project group →
      project), with `access_level: "group_access"`.

    **Search, sorting and pagination** work the same for every caller. `search` filters before the page is cut,
    `pagination.total` counts every match and `has_more` says whether another page follows. Without `sort_by`,
    root callers get the newest projects first unless they search; everyone else gets projects by name. Ties
    fall back to the project id, so consecutive pages never overlap or skip a project. Each project carries
    its `created_at`.

    **Responses:** 400 `VAL_3001` for a `limit` outside 1-500, a `search` over 200 characters or an unknown
    `sort_by`; 401 missing, invalid or expired access token; 404 caller's user record not found.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    user_data = get_user_by_hash(session_data.user_hash)
    if not user_data:
        raise NotFoundError(
            message="User not found",
            error_code=ErrorCode.USER_NOT_FOUND,
            details={"user_hash": session_data.user_hash}
        )

    # Root sees every project and admin users their assigned ones; session permission
    # names (a consumer's global role may carry `admin`) grant no admin view.
    scope = resolve_admin_scope(user_data.id)
    is_admin = scope.is_admin
    if scope.is_root:
        visible_project_ids = None
    elif is_admin:
        visible_project_ids = scope.project_ids
    else:
        # Everyone else reaches projects through their user groups.
        visible_project_ids = [project.id for project in get_user_accessible_projects(user_data.id) or []]

    field = sort_by or ("created_at" if scope.is_root and not search_words(search) else "name")
    direction = sort_order or ("desc" if field == "created_at" else "asc")
    projects, total_count = project_page(visible_project_ids, limit, offset, field, direction, search)

    access_level = "admin_access" if is_admin else "group_access"
    # Non-admin users reach projects through the groups-of-groups chain; their global
    # permissions are not project-scoped, so the honest answer is group-based access.
    access_through = "admin_access" if is_admin else "user_group"
    projects_with_access = [
        ProjectAccessInfo(
            project_hash=project.project_hash,
            project_name=project.project_name,
            project_description=project.project_description,
            created_at=project.project_created,
            access_level=access_level,
            access_through=access_through,
        )
        for project in projects
    ]

    pagination = PaginationInfo(
        limit=limit,
        offset=offset,
        total=total_count,
        has_more=offset + len(projects_with_access) < total_count
    )

    return ListProjectsResponse(
        success=True,
        projects=projects_with_access,
        pagination=pagination,
        user_access_level="admin" if is_admin else "user"
    )

@router.post("", response_model=CreateProjectResponse)
async def create_new_project(
        request: Request,
        project_name: str = Form(..., description="Project name (required, non-empty; names do not have to be unique)."),
        project_description: Optional[str] = Form(None, description="Optional free-text project description."),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> CreateProjectResponse:
    """
    Create a project and bootstrap its default group chain.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie) of a
    root user. Creating a project is a platform operation: admin users (who administer only the projects root
    assigns them) and consumers get 403 whatever permissions their session carries.

    **Request:** form fields (`application/x-www-form-urlencoded` or `multipart/form-data`): `project_name`
    (required) and optional `project_description`.

    **Effects:** the caller is recorded as creator and owner. A dedicated project group containing the new
    project is created, plus three user groups (`admin_…`, `user_…`, `readonly_…`, suffixed with the internal
    project id) that are granted that project group. No users are added to those groups; assign admin users
    with `PUT /user-types/admin/{user_hash}/projects`.

    **Responses:** 200 with the new `project.project_hash`; 400 missing or empty `project_name`;
    401 missing, invalid or expired access token; 403 caller is not a root user.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Creating a tenant is a platform operation: root only. Admin users administer the
    # projects root assigns them, and session permission names grant nothing here.
    if not resolve_admin_scope(session_data.user_id).is_root:
        raise AuthorizationError(
            message="Root user access required to create projects",
            error_code=ErrorCode.INSUFFICIENT_PERMISSIONS,
            details={"required_user_type": "root"}
        )

    # Get current user for audit trail
    user_data = get_user_by_hash(session_data.user_hash)

    if not project_name:
        raise ValidationError(
            message="Project name is required",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"field": "project_name"}
        )

    # Create project - db layer handles errors
    new_project = create_project(project_name, project_description, created_by=user_data.id, owner_id=user_data.id)

    if not new_project:
        raise InternalError(
            message="Failed to create project",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"project_name": project_name}
        )

    logger.info(f"Project created: {project_name} by user: {user_data.username}")

    project_info = ProjectInfo(
        project_hash=new_project.project_hash,
        project_name=new_project.project_name,
        project_description=new_project.project_description,
        created_at=getattr(new_project, 'project_created', None)
    )

    request.state.audit_affected_project_id = new_project.id
    return CreateProjectResponse(
        success=True,
        message=f"Project \"{project_name}\" created successfully",
        project=project_info
    )


def _visible_statistics(stats: Optional[Dict[str, Any]], project_id: Any, scope: Any) -> Dict[str, Any]:
    """``statistics`` as the caller may see it.

    ``group_distribution`` names every user group that reaches the project, with its member
    count. Root sees all of it; an admin of the project sees the groups fully in their scope,
    as ``GET /projects/{hash}/groups`` lists them; anyone else gets ``{}``.
    """
    stats = dict(stats or {})
    distribution = stats.get("group_distribution") or {}
    if scope.is_root or not distribution:
        return stats
    visible: Dict[str, int] = {}
    if scope.allows_project(project_id):
        groups = get_user_groups_for_project(project_id) or []
        administered = groups_in_scope(scope, "user", [group.id for group in groups])
        names = {group.group_name for group in groups if str(group.id) in administered}
        visible = {name: count for name, count in distribution.items() if name in names}
    stats["group_distribution"] = visible
    return stats


@router.get("/{project_hash}", response_model=ProjectDetailsResponse)
async def get_project_details(
        request: Request,
        project_hash: str = Path(..., description="Project hash."),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> ProjectDetailsResponse:
    """
    Get one project's details, statistics and the project groups it belongs to.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie).
    Root users can read any active project, archived ones included; admin users can read the active,
    non-archived projects they are assigned to administer. Other callers (including consumers whose global role
    grants the `admin` permission, and admins on projects they are not assigned) need access through their
    user groups; archived projects are never reachable that way.

    **Response notes:**
    - `user_access.permissions` holds the caller's session permissions when the caller administers the project
      (`access_level: "admin_access"`) and `[]` otherwise.
    - `user_access.user_groups` lists all of the caller's user groups, not only those that grant this project.
    - `project_groups` lists the active project groups that contain the project.
    - `statistics.group_distribution` maps user group names to member counts. Root sees every group that
      reaches the project, an admin of the project only the groups fully in their scope (those
      `GET /projects/{project_hash}/groups` lists), and other callers get `{}`. The totals in `statistics`
      still count every group.

    **Responses:** 401 missing, invalid or expired access token; 403 no access to this project;
    404 unknown or deleted project.
    `statistics` reports group-based access counts; `active_sessions` is null because
    the statistics procedure does not measure sessions.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Get project details
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )

    # Get user data
    user_data = get_user_by_hash(session_data.user_hash)

    # Check if user has access to this project.
    # Admin users always have access. Non-admin users must have group-based
    # access (verified via accessible projects list). We do NOT use
    # get_user_permissions() here because it returns GLOBAL permissions,
    # not project-scoped ones — a consumer with no global permissions but valid
    # group access would be incorrectly denied.
    session_permissions = getattr(session_data, 'permissions', [])
    # The admin view covers only projects the caller administers (root: all; admin
    # users: assigned). Everyone else, whatever their session permissions, needs
    # group access to the project.
    admin_scope = resolve_admin_scope(session_data.user_id)
    is_admin = admin_scope.allows_project(project.id)

    if not is_admin:
        accessible = get_user_accessible_projects(user_data.id)
        has_access = any(p.id == project.id for p in accessible)
        if not has_access:
            raise AuthorizationError(
                message="Access denied to this project",
                error_code=ErrorCode.PROJECT_ACCESS_DENIED,
                details={"project_hash": project_hash}
            )

    # Get project statistics
    project_stats = _visible_statistics(get_project_stats(project.id), project.id, admin_scope)

    # Get user groups that have access to this project
    user_groups = get_user_groups_for_user(user_data.id)

    # Get project_groups this project belongs to (groups-of-groups architecture)
    project_groups = get_project_groups_for_project(project.id)
    # A group containing this project may belong to another project; name that one only
    # for callers who administer it (consumers reach this route too).
    group_projects = project_group_projects(
        [pg.id for pg in project_groups],
        lambda project_id: project_id == str(project.id) or admin_scope.allows_project(project_id),
    )
    project_groups_info = [
        {
            "group_hash": pg.group_hash,
            "group_name": pg.group_name,
            "description": getattr(pg, 'group_description', None),
            **group_projects.get(str(pg.id), NO_PROJECT_GROUP_PROJECT),
        }
        for pg in project_groups
    ]

    project_info = ProjectInfo(
        project_hash=project.project_hash,
        project_name=project.project_name,
        project_description=project.project_description,
        created_at=getattr(project, 'project_created', None)
    )

    user_access = {
        "permissions": session_permissions if is_admin else [],
        "access_level": "admin_access" if is_admin else "group_access",
        "user_groups": [group.group_name for group in user_groups]
    }

    request.state.audit_affected_project_id = project.id
    return ProjectDetailsResponse(
        success=True,
        project=project_info,
        user_access=user_access,
        statistics=project_stats,
        project_groups=project_groups_info
    )

@router.put("/{project_hash}", response_model=UpdateProjectResponse)
async def update_project_details(
        request: Request,
        project_hash: str = Path(..., description="Project hash."),
        project_name: Optional[str] = Form(None, description="New project name. Omitted or empty keeps the current name."),
        project_description: Optional[str] = Form(None, description=(
            "New project description. Omitted or empty keeps the current description (it cannot be cleared)."
        )),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> UpdateProjectResponse:
    """
    Update a project's name and/or description.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie) of a
    root user, or of an admin user assigned to administer the project. Consumers get 403 whatever
    permissions their session carries (including `admin` or `manage_users` from a global role). Root may update any active project (archived included); admin
    assignments never cover archived projects.

    **Request:** form fields `project_name` and/or `project_description`; at least one must be non-empty.

    **Responses:** 400 nothing to update; 401 missing, invalid or expired access token; 403 caller is not root
    or an admin user, or does not administer this project; 404 unknown or deleted project.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Root administers every project and admin users their assigned ones; session
    # permission names (a consumer's global role may carry them) grant no scope.
    scope = _require_admin_caller(session_data, "Admin permission required")

    # Get project
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )
    require_project_in_scope(scope, project)

    # Get current user for audit trail
    user_data = get_user_by_hash(session_data.user_hash)

    update_name = project_name
    update_description = project_description

    # Update project
    updated_project = update_project(
        project.id,
        project_name=update_name,
        project_description=update_description,
        updated_by=user_data.id
    )

    if not updated_project:
        raise InternalError(
            message="Failed to update project",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"project_hash": project_hash}
        )

    project_info = ProjectInfo(
        project_hash=updated_project.project_hash,
        project_name=updated_project.project_name,
        project_description=updated_project.project_description
    )

    request.state.audit_affected_project_id = project.id
    return UpdateProjectResponse(
        success=True,
        message="Project updated successfully",
        project=project_info
    )

@router.delete("/{project_hash}", response_model=DeleteProjectResponse)
async def delete_project_endpoint(
        request: Request,
        project_hash: str = Path(..., description="Project hash."),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> DeleteProjectResponse:
    """
    Soft-delete a project.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie) of a
    root user, or of an admin user assigned to administer the project. Consumers get 403 whatever
    permissions their session carries (including `admin` or `manage_users` from a global role).

    **Effects:** the project is marked inactive and removed from every project group, and its stored session
    records are deactivated. Access tokens scoped to the project fail validation (401) on their next use, and
    the project returns 404 on every endpoint afterwards. Its default user groups and project group are kept.

    **Responses:** 401 missing, invalid or expired access token; 403 caller is not root or an admin user, or does
    not administer this project; 404 unknown or already deleted project.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Root administers every project and admin users their assigned ones; session
    # permission names (a consumer's global role may carry them) grant no scope.
    scope = _require_admin_caller(session_data, "Admin permission required")

    # Get project
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )
    require_project_in_scope(scope, project)

    # Get current user for audit trail
    user_data = get_user_by_hash(session_data.user_hash)

    # Delete project
    if delete_project(project.id, deleted_by=user_data.id):
        deleted_project_info = ProjectInfo(
            project_hash=project.project_hash,
            project_name=project.project_name,
            project_description=project.project_description
        )

        request.state.audit_affected_project_id = project.id
        return DeleteProjectResponse(
            success=True,
            message=f"Project \"{project.project_name}\" deleted successfully",
            deleted_project=deleted_project_info,
            warning="All user group access to this project has been revoked"
        )
    else:
        raise InternalError(
            message="Failed to delete project",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"project_hash": project_hash}
        )

@router.get("/{project_hash}/members", response_model=ProjectMembersResponse)
async def list_project_members(
        request: Request,
        project_hash: str = Path(..., description="Project hash."),
        limit: int = Query(50, ge=1, le=100, description="Maximum number of members to return (1-100)."),
        offset: int = Query(0, ge=0, description="Number of members to skip."),
        user_type: Optional[str] = Query(None, description=(
            "Only return members of this exact user type: `root`, `admin` or `consumer`. Omit for all types."
        )),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> ProjectMembersResponse:
    """
    List the users who can access a project, with pagination.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie) of a
    root user, or of an admin user assigned to administer the project. Consumers get 403 whatever
    permissions their session carries (including `admin` or `manage_users` from a global role).

    Members are active users who reach the project through the group chain, plus active root accounts when the caller is root.
    Archived projects therefore return no members. Results are ordered by user type, then username.
    - `joined_at` is the earliest group grant (project creation time for root users); `granted_by` is always `null`.
    - `groups` is filled only for consumers and lists user groups visible to the caller.
    - `statistics.total_members` is the full count; the per-type and `active_members` counts cover only this page.

    **Responses:** 401 missing, invalid or expired access token; 403 caller is not root or an admin user, or does
    not administer this project; 404 unknown or deleted project.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Root administers every project and admin users their assigned ones; session
    # permission names (a consumer's global role may carry them) grant no scope.
    scope = _require_admin_caller(session_data, "Admin permission required to list project members")

    # Get project
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )
    require_project_in_scope(scope, project)

    results, total_count = get_project_members_page(
        project_id=project.id,
        limit=limit,
        offset=offset,
        user_type=user_type,
        include_root=scope.is_root,
    )

    # The consumers' user groups, and which of them the caller administers: one query each for
    # the page. Permissions are not read per member: they are global, not per project.
    consumer_groups = user_groups_of_users(row["user_id"] for row in results if row["user_type"] == "consumer")
    administered = groups_in_scope(
        scope, "user", [group_id for groups in consumer_groups.values() for group_id, _ in groups],
    )

    # Build members list
    members = []
    for row in results:
        user_id = row["user_id"]
        user_hash = row["user_hash"]
        username = row["username"]
        email = row["email"]
        user_type_val = row["user_type"]
        is_active = row["is_active"]
        created_at = row["created_at"]
        granted_at = row["granted_at"]
        granted_by = row["granted_by"]

        # Consumers list the user groups visible to the caller.
        groups = []
        if user_type_val == 'consumer':
            groups = [name for group_id, name in consumer_groups.get(str(user_id), []) if group_id in administered]

        # access_level reflects the user's type within this project context,
        # not their global permissions.
        if user_type_val == 'root':
            member_access_level = "root_access"
        elif user_type_val == 'admin':
            member_access_level = "admin_access"
        else:
            member_access_level = "group_access"

        member_info = {
            "user_hash": user_hash,
            "username": username,
            "email": email,
            "user_type": user_type_val,
            "is_active": is_active,
            "groups": groups,
            "access_level": member_access_level,
            "joined_at": granted_at,
            "granted_by": granted_by,
            "created_at": created_at
        }

        members.append(member_info)

    project_info = ProjectInfo(
        project_hash=project.project_hash,
        project_name=project.project_name,
        project_description=project.project_description
    )

    pagination = PaginationInfo(
        limit=limit,
        offset=offset,
        total=total_count,
        has_more=offset + limit < total_count
    )

    # Build statistics
    stats = {
        "total_members": total_count,
        "root_users": len([m for m in members if m["user_type"] == "root"]),
        "admin_users": len([m for m in members if m["user_type"] == "admin"]),
        "consumer_users": len([m for m in members if m["user_type"] == "consumer"]),
        "active_members": len([m for m in members if m["is_active"]])
    }

    request.state.audit_affected_project_id = project.id
    return ProjectMembersResponse(
        success=True,
        project=project_info,
        members=members,
        pagination=pagination,
        statistics=stats
    )

# REMOVED: Direct user-to-project assignment endpoints
# Users can ONLY access projects through user groups.
# To add users to a project:
#   1. Add user to a user group: POST /admin/user-groups/{group_hash}/members
#   2. Put the project in a project group: POST /admin/project-groups/{group_hash}/projects
#   3. Grant the user group that project group: POST /admin/user-groups/{group_hash}/project-groups
#
# The following endpoints have been removed to enforce group-based access:
#   - POST /projects/{project_hash}/members (add user directly)
#   - DELETE /projects/{project_hash}/members/{user_hash} (remove user directly)
#
# Use the admin user-groups endpoints instead for proper group-based access control.


@router.get("/{project_hash}/activity")
async def get_project_activity(
        request: Request,
        project_hash: str = Path(..., description="Project hash."),
        limit: int = Query(50, ge=1, le=100, description="Maximum number of activity entries to return (1-100)."),
        offset: int = Query(0, ge=0, description="Number of activity entries to skip."),
        activity_type: Optional[str] = Query(None, description=(
            "Only return entries with this exact activity type code (for example `user_login`)."
        )),
        days: int = Query(30, ge=1, le=365, description="Look-back window in days (1-365)."),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> Dict[str, Any]:
    """
    Get a project's activity-log feed, newest first, with pagination.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie).
    Root users can read any active project and admin users the projects they are assigned to administer; other
    callers (including consumers whose global role grants the `admin` permission) need access through their
    user groups (never granted for archived projects).

    Entries are filtered by `activity_type` and the `days` window; `pagination.total` is the real filtered
    count. Members see the event ID, type, name, project, time, and severity. Project administrators also see actor and audit metadata.

    **Responses:** 401 missing, invalid or expired access token; 403 no access to this project;
    404 unknown or deleted project.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Get project
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )

    # Check user access to project
    current_user = get_user_by_hash(session_data.user_hash)
    # The admin view covers only projects the caller administers (root: all; admin
    # users: assigned). Everyone else, whatever their session permissions, needs
    # group access to the project.
    is_admin = resolve_admin_scope(session_data.user_id).allows_project(project.id)

    if not is_admin:
        accessible = get_user_accessible_projects(current_user.id)
        has_access = any(p.id == project.id for p in accessible)
        if not has_access:
            raise AuthorizationError(
                message="Access denied to this project",
                error_code=ErrorCode.PROJECT_ACCESS_DENIED,
                details={"project_hash": project_hash}
            )

    # Get project activities
    activities = get_recent_activity(
        limit=limit,
        offset=offset,
        project_id=project.id,
        allowed_projects=frozenset({project.id}),
        activity_type=activity_type,
        days=days
    )

    # Get total count for honest pagination
    total_count = count_activity_logs(
        project_id=project.id,
        allowed_projects=frozenset({project.id}),
        activity_type=activity_type,
        days=days
    )

    if not is_admin:
        # Members get the project event feed. Administrative audit metadata is privileged.
        member_fields = ("id", "activity_type", "activity_name", "project_id", "created_at", "severity_level")
        activities = [{field: row.get(field) for field in member_fields} for row in activities]

    # Format response to match expected structure
    activities = {
        "activities": activities,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total_count,
            "has_more": offset + limit < total_count
        }
    }

    request.state.audit_affected_project_id = project.id
    return {
        "success": True,
        "project": {
            "project_hash": project.project_hash,
            "project_name": project.project_name
        },
        "activities": activities["activities"],
        "pagination": activities["pagination"],
        "filters": {
            "activity_type": activity_type,
            "days": days
        },
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    }

@router.get("/{project_hash}/stats")
async def get_detailed_project_stats(
        request: Request,
        project_hash: str = Path(..., description="Project hash."),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> Dict[str, Any]:
    """
    Get a project's summary and access statistics.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie).
    Root users can read any active project and admin users the projects they are assigned to administer; other
    callers (including consumers whose global role grants the `admin` permission) need access through their
    user groups (never granted for archived projects).

    Returns the project's hash, name and description, the same `statistics` object embedded in the project
    details response, and a `generated_at` timestamp. No activity metrics or health scores are computed.
    `statistics.group_distribution` is filtered as in the details response: complete for root, limited to the
    groups fully in scope for an admin of the project, and `{}` for other callers.

    **Responses:** 401 missing, invalid or expired access token; 403 no access to this project;
    404 unknown or deleted project.
    `statistics` reports group-based access counts; `active_sessions` is null because
    the statistics procedure does not measure sessions.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Get project
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )

    # Check user access to project
    current_user = get_user_by_hash(session_data.user_hash)
    # The admin view covers only projects the caller administers (root: all; admin
    # users: assigned). Everyone else, whatever their session permissions, needs
    # group access to the project.
    scope = resolve_admin_scope(session_data.user_id)
    is_admin = scope.allows_project(project.id)

    if not is_admin:
        accessible = get_user_accessible_projects(current_user.id)
        has_access = any(p.id == project.id for p in accessible)
        if not has_access:
            raise AuthorizationError(
                message="Access denied to this project",
                error_code=ErrorCode.PROJECT_ACCESS_DENIED,
                details={"project_hash": project_hash}
            )

    # Get detailed project statistics
    stats = _visible_statistics(get_project_stats(project.id), project.id, scope)

    request.state.audit_affected_project_id = project.id
    return {
        "success": True,
        "project": {
            "project_hash": project.project_hash,
            "project_name": project.project_name,
            "project_description": project.project_description
        },
        "statistics": stats,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    }

@router.patch(
    "/{project_hash}/owner",
    responses={501: {"description": "Not implemented: returned for every request that passes validation."}},
)
async def transfer_project_ownership(
        project_hash: str = Path(..., description="Project hash."),
        new_owner_hash: str = Form(..., description="User hash of the proposed new owner (must be an active user)."),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> Dict[str, Any]:
    """
    Not implemented: validates a project ownership transfer request, then always returns 501.

    Ownership is never changed; the route is reserved for a future implementation.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie) of a
    root user, or of an admin user assigned to administer the project. Consumers get 403 whatever
    permissions their session carries (including `admin` or `manage_users` from a global role).

    **Request:** form field `new_owner_hash`.

    **Responses:** 400 missing `new_owner_hash`; 401 missing, invalid or expired access token; 403 caller is not
    root or an admin user, or does not administer this project; 404 unknown project or new owner; otherwise 501 with error code `FEATURE_NOT_IMPLEMENTED`.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Root administers every project and admin users their assigned ones; session
    # permission names (a consumer's global role may carry them) grant no scope.
    scope = _require_admin_caller(session_data, "Admin permission required to transfer project ownership")

    # Get project and users
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )
    require_project_in_scope(scope, project)

    new_owner = get_user_by_hash(new_owner_hash)
    if not new_owner:
        raise NotFoundError(
            message="New owner not found",
            error_code=ErrorCode.USER_NOT_FOUND,
            details={"user_hash": new_owner_hash}
        )

    current_user = get_user_by_hash(session_data.user_hash)

    # Ownership transfer not yet implemented — return 501 Not Implemented
    raise FeatureNotImplementedError(
        message="Project ownership transfer is not yet implemented",
        error_code=ErrorCode.FEATURE_NOT_IMPLEMENTED,
        details={
            "operation": "transfer_ownership",
            "project_hash": project_hash,
            "status": "planned",
            "note": "This endpoint is reserved for future implementation"
        }
    )

@router.patch(
    "/{project_hash}/archive",
    responses={501: {"description": "Not implemented: returned for every request that passes validation."}},
)
async def archive_unarchive_project(
        project_hash: str = Path(..., description="Project hash."),
        archived: bool = Form(..., description="`true` to archive, `false` to unarchive (currently has no effect)."),
        credentials: HTTPAuthorizationCredentials = Depends(security)
) -> Dict[str, Any]:
    """
    Not implemented: validates a project archive/unarchive request, then always returns 501.

    The archive flag is never changed through the API. Projects whose archive flag is set in the database are
    excluded from project listings, group-based access, member lists, login project selection and access-token
    validation.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie) of a
    root user, or of an admin user assigned to administer the project. Consumers get 403 whatever
    permissions their session carries (including `admin` or `manage_users` from a global role).

    **Request:** form field `archived` (boolean).

    **Responses:** 400 missing or non-boolean `archived`; 401 missing, invalid or expired access token; 403
    caller is not root or an admin user, or does not administer this project; 404 unknown project; otherwise 501 with error code `FEATURE_NOT_IMPLEMENTED`.
    """
    access_token = credentials.credentials
    session_data = validate_session(access_token)

    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Root administers every project and admin users their assigned ones; session
    # permission names (a consumer's global role may carry them) grant no scope.
    scope = _require_admin_caller(session_data, "Admin permission required to archive/unarchive projects")

    # Get project
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )
    require_project_in_scope(scope, project)

    current_user = get_user_by_hash(session_data.user_hash)

    # Archive/unarchive not yet implemented — return 501 Not Implemented
    raise FeatureNotImplementedError(
        message="Project archive/unarchive is not yet implemented",
        error_code=ErrorCode.FEATURE_NOT_IMPLEMENTED,
        details={
            "operation": "archive_project",
            "project_hash": project_hash,
            "archived": archived,
            "status": "planned",
            "note": "This endpoint is reserved for future implementation"
        }
    )


# =================== NEW GROUP-PROJECT ENDPOINTS ===================

@router.get("/{project_hash}/groups", response_model=ListUserGroupsResponse)
async def list_project_user_groups(
        request: Request,
        project_hash: str = Path(..., description="Project hash."),
        limit: int = Query(100, ge=1, le=500, description="Maximum number of user groups to return (1-500)."),
        offset: int = Query(0, ge=0, description="Number of user groups to skip."),
        credentials: HTTPAuthorizationCredentials = Depends(security)) -> ListUserGroupsResponse:
    """
    List the user groups that can access a project through its project groups.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie) of a
    root user, or of an admin user assigned to administer the project. Consumers get 403 whatever
    permissions their session carries (including `admin` or `manage_users` from a global role).

    Groups are sorted by name and include their active `member_count`; `pagination.total` is the full count.
    Read-only: grant access by adding the project to a project group
    (`POST /admin/project-groups/{group_hash}/projects`) and granting a user group that project group
    (`POST /admin/user-groups/{group_hash}/project-groups`).

    **Responses:** 401 missing, invalid or expired access token; 403 caller is not root or an admin user, or does
    not administer this project; 404 unknown or deleted project.
    """

    # Validate session
    access_token = credentials.credentials
    session_data = validate_session(access_token)
    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    # Root administers every project and admin users their assigned ones; session
    # permission names (a consumer's global role may carry them) grant no scope.
    scope = _require_admin_caller(session_data, "Admin permission required to list project groups")

    # Resolve project
    project = get_project_by_hash(project_hash)
    if not project:
        raise NotFoundError(
            message="Project not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND,
            details={"project_hash": project_hash}
        )
    require_project_in_scope(scope, project)

    # Fetch groups; one footprint query decides which of them the caller administers.
    project_groups = get_user_groups_for_project(project.id)
    administered = groups_in_scope(scope, "user", [group.id for group in project_groups])
    groups_all = [group for group in project_groups if str(group.id) in administered]
    groups_paginated = groups_all[offset:offset + limit]
    group_projects = user_group_projects([grp.id for grp in groups_paginated], scope_visibility(scope))

    user_groups_info = []
    for grp in groups_paginated:
        user_groups_info.append(AdminUserGroupInfo(
            group_hash=grp.group_hash,
            group_name=grp.group_name,
            description=grp.group_description,
            member_count=grp.member_count,
            created_at=grp.created_at,
            updated_at=grp.updated_at,
            **group_projects.get(str(grp.id), NO_USER_GROUP_PROJECT),
        ))

    pagination = PaginationInfo(
        limit=limit,
        offset=offset,
        total=len(groups_all),
        has_more=(offset + limit) < len(groups_all)
    )

    request.state.audit_affected_project_id = project.id
    return ListUserGroupsResponse(
        success=True,
        user_groups=user_groups_info,
        pagination=pagination
    )


# ===================================================================================
# GROUPS-OF-GROUPS ARCHITECTURE NOTE
# ===================================================================================
# Direct user group → project assignment is NOT supported.
# The system uses GROUPS-OF-GROUPS architecture:
#
#   USER → USER_GROUP → PROJECT_GROUP → PROJECT
#
# To grant a user group access to a project:
#   1. Create/use a Project Group: POST /admin/project-groups
#   2. Add project to Project Group: POST /admin/project-groups/{hash}/projects
#   3. Grant User Group access to Project Group: POST /admin/user-groups/{hash}/project-groups
#
# This ensures proper access control hierarchy and scalability.
# ===================================================================================
