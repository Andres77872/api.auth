"""
Admin Project Group Management Routes

Handles project group administration including creation, management,
and project membership for the group-based multi-project authentication system.

Project groups are containers that group projects together. Users gain access
to projects through the groups-of-groups architecture:

    USER → USER_GROUP → PROJECT_GROUP → PROJECT

Note: Project groups do NOT have permissions attached to them directly.
Permissions are managed through global_permission_groups and user_group assignments.
"""

import logging
from typing import List, Literal, Optional

from fastapi import APIRouter, HTTPException, Depends, Query, Path, Form
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel

from src.Util.Models import (
    ListProjectGroupsResponse, CreateProjectGroupResponse, ProjectGroupDetailsResponse,
    UpdateProjectGroupResponse, DeleteProjectGroupResponse, AssignProjectToGroupResponse,
    RemoveProjectFromGroupResponse,
    ProjectInfo, ProjectGroupInfo, PaginationInfo,
    ProjectGroupUserGroupInfo, ProjectGroupUserGroupsResponse,
)
from src.Util.security import HTTPBearerOrCookie
from src.Util.db import (
    validate_session, get_user_by_hash, get_project_by_hash,
    create_project_group, get_project_group_by_hash,
    update_project_group,
    delete_project_group, assign_project_to_group, remove_project_from_group,
    get_projects_in_group,
)
from src.Util.error_handler import (
    AuthenticationError, AuthorizationError, ValidationError,
    NotFoundError, ConflictError, InternalError, ErrorCode, mask_uuid
)
from src.Util.db_error_wrapper import handle_db_operation
from src.Util.admin_group_scope import (
    group_authorization, current_scope, creation_scope_project_id, scoped_group_page,
    revoke_project_sessions_losing_access,
    DEFAULT_GROUPS_DOC, GROUP_SEARCH_DOC, GROUP_SORT_DOC,
)
from src.Util.text_search import MAX_SEARCH_LENGTH
from src.Util.admin_scope import require_admin_scope, resolve_admin_scope
from src.Util.db.db_project_groups import get_user_group_grant_times, get_users_with_access_to_project_group
from src.Util.db.db_group_members import project_group_project_counts, user_group_member_counts
from src.Util.db.db_group_projects import (
    NO_PROJECT_GROUP_PROJECT, NO_USER_GROUP_PROJECT, project_group_projects, scope_visibility,
    user_group_projects,
)

# Configure logging
logger = logging.getLogger(__name__)


def _project_group_project(group) -> dict:
    """`scope_project` and `is_project_default` of one project group, limited to projects the caller sees."""
    projects = project_group_projects([group.id], scope_visibility(current_scope()))
    return projects.get(str(group.id), NO_PROJECT_GROUP_PROJECT)

# Initialize router and security
router = APIRouter(prefix="/admin/project-groups", tags=["Admin - Project Groups"])
security = HTTPBearerOrCookie()


# Note: All endpoints use Form data instead of JSON/Pydantic models for consistency


# Helper function to check admin permissions
async def require_admin(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Require a live root/admin identity; permission names cannot grant scope."""
    session_data = validate_session(credentials.credentials)
    if not session_data:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID
        )

    require_admin_scope(resolve_admin_scope(session_data.user_id))

    return session_data


@router.get("", response_model=ListProjectGroupsResponse)
@group_authorization("project", "list")
async def list_project_groups(
        limit: int = Query(50, ge=1, le=1000, description="Maximum number of project groups to return (1-1000)."),
        offset: int = Query(0, ge=0, description="Number of project groups to skip."),
        sort_by: str = Query('group_name', description=GROUP_SORT_DOC),
        sort_order: str = Query('ASC', description="`DESC` (case-insensitive) for descending; any other value sorts ascending."),
        search: Optional[str] = Query(None, max_length=MAX_SEARCH_LENGTH, description=GROUP_SEARCH_DOC),
        default_groups: Literal["include", "exclude", "only"] = Query("include", description=DEFAULT_GROUPS_DOC),
        session_data=Depends(require_admin)
) -> ListProjectGroupsResponse:
    """
    List active project groups with their project counts.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every administrative project in the group.

    `project_count` counts active, non-archived projects. The list includes the dedicated project group created
    automatically for each new project (`default_groups=exclude` leaves those out).

    **Pagination:** scope, `search` and `default_groups` filter before `limit`/`offset`, and
    `pagination.total` counts the matches.

    **Responses:** 401 missing, invalid or expired access token; 403 missing permission; 400 `VAL_3001`
    invalid `default_groups`, a `search` over 200 characters or another query value out of range.
    """
    project_groups, total_count = scoped_group_page(
        "project", current_scope(), limit, offset, sort_by, sort_order, search,
        default_groups=default_groups,
    )

    # Add project counts and the project each group belongs to, one query each for the page
    group_ids = [group.id for group in project_groups]
    scope_projects = project_group_projects(group_ids, scope_visibility(current_scope()))
    project_counts = project_group_project_counts(group_ids)
    groups_with_counts = []
    for group in project_groups:
        group_info = ProjectGroupInfo(
            group_hash=group.group_hash,
            group_name=group.group_name,
            description=group.group_description,
            project_count=project_counts.get(str(group.id), 0),
            created_at=group.created_at,
            **scope_projects.get(str(group.id), NO_PROJECT_GROUP_PROJECT),
        )
        groups_with_counts.append(group_info)

    pagination = PaginationInfo(
        limit=limit,
        offset=offset,
        total=total_count,
        has_more=offset + len(project_groups) < total_count,
    )

    return ListProjectGroupsResponse(
        success=True,
        project_groups=groups_with_counts,
        pagination=pagination
    )


@router.post("", response_model=CreateProjectGroupResponse)
@group_authorization("project", "create")
async def create_project_group_endpoint(
        group_name: str = Form(..., description="Unique project group name (required, non-empty)."),
        description: Optional[str] = Form(None, description="Optional project group description."),
        project_hash: Optional[str] = Form(None, description="Administrative project hash; required for admin creation, root-only on updates. Does not grant access."),
        session_data=Depends(require_admin)
) -> CreateProjectGroupResponse:
    """
    Create an empty project group.

    Project groups are containers of projects and carry no permissions; users reach projects through
    user → user group → project group → project.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every project in the group.

    **Request:** form fields `group_name` (required), optional `description`, and `project_hash`
    (required for admin creation; optional for root). The administrative binding grants no access.

    **Responses:** 400 missing or empty `group_name`; 401 missing, invalid or expired access token; 403 missing
    permission; 409 name already in use (names of deleted groups stay reserved).
    """
    # Get current user for audit trail
    user_data = handle_db_operation(
        lambda: get_user_by_hash(session_data.user_hash),
        error_context="get user for project group creation",
        not_found_message=f"User not found: {mask_uuid(session_data.user_hash)}"
    )

    create_name = group_name
    create_description = description

    if not create_name:
        raise ValidationError(
            message="Group name is required",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"field": "group_name"}
        )

    # Create a project container.
    new_group = handle_db_operation(
        lambda: create_project_group(
            create_name,
            create_description,
            created_by=user_data.id,
            scope_project_id=creation_scope_project_id()
        ),
        error_context="create project group"
    )

    if not new_group:
        raise InternalError(
            message="Project group creation failed",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"operation": "create_project_group"}
        )

    group_info = ProjectGroupInfo(
        group_hash=new_group.group_hash,
        group_name=new_group.group_name,
        description=new_group.group_description,
        project_count=0,
        created_at=new_group.created_at,
        **_project_group_project(new_group),
    )

    return CreateProjectGroupResponse(
        success=True,
        message=f"Project group \"{create_name}\" created successfully",
        project_group=group_info
    )


@router.get("/{group_hash}", response_model=ProjectGroupDetailsResponse)
@group_authorization("project", "read")
async def get_project_group_details(
        group_hash: str = Path(..., description="Project group hash."),
        session_data=Depends(require_admin)
) -> ProjectGroupDetailsResponse:
    """
    Get a project group and the projects assigned to it.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every project in the group.

    `assigned_projects`, `project_group.project_count` and `statistics.total_projects` include only active,
    non-archived projects, sorted by name.

    **Responses:** 401 missing, invalid or expired access token; 403 missing permission;
    404 unknown or deleted project group.
    """
    # Get project group
    project_group = handle_db_operation(
        lambda: get_project_group_by_hash(group_hash),
        error_context="get project group by hash",
        not_found_message=f"Project group not found: {mask_uuid(group_hash)}"
    )

    # Get assigned projects
    assigned_projects = handle_db_operation(
        lambda: get_projects_in_group(project_group.id),
        error_context="get projects in permission group",
        default_return=[]
    )

    group_info = ProjectGroupInfo(
        group_hash=project_group.group_hash,
        group_name=project_group.group_name,
        description=project_group.group_description,
        project_count=len(assigned_projects),
        created_at=project_group.created_at,
        **_project_group_project(project_group),
    )

    project_list = [
        ProjectInfo(
            project_hash=project.project_hash,
            project_name=project.project_name,
            project_description=project.project_description
        ) for project in assigned_projects
    ]

    statistics_info = {
        "total_projects": len(assigned_projects)
    }

    return ProjectGroupDetailsResponse(
        success=True,
        project_group=group_info,
        assigned_projects=project_list,
        statistics=statistics_info
    )


@router.get("/{group_hash}/user-groups", response_model=ProjectGroupUserGroupsResponse)
@group_authorization("project", "read")
async def list_project_group_user_groups(
        group_hash: str = Path(..., description="Project group hash."),
        limit: int = Query(50, ge=1, le=1000, description="Maximum number of user groups to return (1-1000)."),
        offset: int = Query(0, ge=0, description="Number of user groups to skip."),
        sort_by: str = Query('group_name', description=GROUP_SORT_DOC),
        sort_order: str = Query('asc', description="`desc` (case-insensitive) for descending; any other value sorts ascending."),
        search: Optional[str] = Query(None, max_length=MAX_SEARCH_LENGTH, description=GROUP_SEARCH_DOC),
        default_groups: Literal["include", "exclude", "only"] = Query("include", description=DEFAULT_GROUPS_DOC),
        session_data=Depends(require_admin)
) -> ProjectGroupUserGroupsResponse:
    """
    List the user groups granted a project group: their members can sign in to its projects.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every project in the group. Admins see only the user groups
    `GET /admin/user-groups` shows them, so a grant to a group that also reaches projects outside their scope
    is not listed.

    Each item is a user group as `GET /admin/user-groups` returns it, plus `granted_at`.

    **Pagination:** scope, `search` and `default_groups` filter before `limit`/`offset`, and
    `pagination.total` counts the matches.

    **Responses:** 401 missing, invalid or expired access token; 403 missing permission;
    404 unknown or deleted project group; 400 `VAL_3001` invalid `default_groups`, a `search` over
    200 characters or another query value out of range.
    """
    project_group = handle_db_operation(
        lambda: get_project_group_by_hash(group_hash),
        error_context="get project group by hash",
        not_found_message=f"Project group not found: {mask_uuid(group_hash)}"
    )
    scope = current_scope()
    user_groups, total_count = scoped_group_page(
        "user", scope, limit, offset, sort_by, sort_order, search,
        default_groups=default_groups, granted_project_group_id=project_group.id,
    )
    group_ids = [group.id for group in user_groups]
    projects = user_group_projects(group_ids, scope_visibility(scope))
    granted = get_user_group_grant_times(project_group.id, group_ids)
    member_counts = user_group_member_counts(group_ids, scope)
    items = [
        ProjectGroupUserGroupInfo(
            group_hash=group.group_hash,
            group_name=group.group_name,
            description=group.group_description,
            member_count=member_counts.get(str(group.id), 0),
            created_at=group.created_at,
            granted_at=granted.get(str(group.id)),
            **projects.get(str(group.id), NO_USER_GROUP_PROJECT),
        )
        for group in user_groups
    ]
    return ProjectGroupUserGroupsResponse(
        success=True,
        user_groups=items,
        pagination=PaginationInfo(
            limit=limit,
            offset=offset,
            total=total_count,
            has_more=offset + len(user_groups) < total_count,
        ),
    )


@router.put("/{group_hash}", response_model=UpdateProjectGroupResponse)
@group_authorization("project", "update")
async def update_project_group_endpoint(
        group_hash: str = Path(..., description="Project group hash."),
        group_name: Optional[str] = Form(None, description="New unique name. Omitted or empty keeps the current name."),
        description: Optional[str] = Form(None, description=(
            "New description. Omitted or empty keeps the current description (it cannot be cleared)."
        )),
        project_hash: Optional[str] = Form(None, description="Administrative project hash; required for admin creation, root-only on updates. Does not grant access."),
        session_data=Depends(require_admin)
) -> UpdateProjectGroupResponse:
    """
    Rename a project group and/or change its description.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every project in the group.

    **Request:** form fields `group_name` and/or `description`, or root-only `project_hash`.

    **Responses:** 401 missing, invalid or expired access token; 403 missing permission; 404 unknown or deleted
    project group; 409 name already in use; 500 when neither field has a value.

    """
    # Get project group
    project_group = handle_db_operation(
        lambda: get_project_group_by_hash(group_hash),
        error_context="get project group by hash",
        not_found_message=f"Project group not found: {mask_uuid(group_hash)}"
    )

    update_name = group_name
    update_description = description

    # Update group (permissions parameter omitted - project_groups are containers)
    updated_group = project_group if project_hash and not update_name and not update_description else handle_db_operation(
        lambda: update_project_group(
            project_group.id,
            group_name=update_name,
            group_description=update_description
        ),
        error_context="update project group"
    )

    if not updated_group:
        raise InternalError(
            message="Update failed",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"operation": "update_project_group"}
        )

    group_info = ProjectGroupInfo(
        group_hash=updated_group.group_hash,
        group_name=updated_group.group_name,
        description=updated_group.group_description,
        **_project_group_project(project_group),
    )

    return UpdateProjectGroupResponse(
        success=True,
        message="Project group updated successfully",
        project_group=group_info
    )


@router.delete("/{group_hash}", response_model=DeleteProjectGroupResponse)
@group_authorization("project", "delete")
async def delete_project_group_endpoint(
        group_hash: str = Path(..., description="Project group hash."),
        session_data=Depends(require_admin)
) -> DeleteProjectGroupResponse:
    """
    Soft-delete a project group.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every project in the group.

    **Effects:** the group, its project assignments and every user-group grant to it are deactivated (projects
    themselves are untouched). Active project-scoped sessions (and refresh-token families) of users who can no
    longer reach an affected project through another chain are revoked. The group name stays reserved.

    **Responses:** 401 missing, invalid or expired access token; 403 missing permission;
    404 unknown or already deleted project group.
    """
    # Get project group
    project_group = handle_db_operation(
        lambda: get_project_group_by_hash(group_hash),
        error_context="get project group by hash",
        not_found_message=f"Project group not found: {mask_uuid(group_hash)}"
    )

    # Get current user for audit trail
    user_data = handle_db_operation(
        lambda: get_user_by_hash(session_data.user_hash),
        error_context="get user for project group deletion",
        not_found_message=f"User not found: {mask_uuid(session_data.user_hash)}"
    )

    affected_users = handle_db_operation(
        lambda: get_users_with_access_to_project_group(project_group.id),
        error_context="get users with access to project group",
        default_return=[]
    )
    affected_projects = handle_db_operation(
        lambda: get_projects_in_group(project_group.id),
        error_context="get projects in permission group before delete",
        default_return=[]
    )
    affected_user_ids = [user.id for user in affected_users]
    affected_project_ids = [project.id for project in affected_projects]

    # Delete group
    success = handle_db_operation(
        lambda: delete_project_group(project_group.id, deleted_by=user_data.id),
        error_context="delete project group"
    )
    
    if success:
        revoke_project_sessions_losing_access(
            user_ids=affected_user_ids,
            project_ids=affected_project_ids,
            reason="project_group_deleted",
        )
        return DeleteProjectGroupResponse(
            success=True,
            message=f"Project group \"{project_group.group_name}\" deleted successfully",
            warning="All project assignments have been removed"
        )
    else:
        raise InternalError(
            message="Delete failed",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"operation": "delete_project_group"}
        )


@router.post("/{group_hash}/projects", response_model=AssignProjectToGroupResponse)
@group_authorization("project", "add")
async def assign_project_to_group_endpoint(
        group_hash: str = Path(..., description="Project group hash."),
        project_hash: str = Form(..., description="Hash of the project to add (any non-deleted project)."),
        session_data=Depends(require_admin)
) -> AssignProjectToGroupResponse:
    """
    Add a project to a project group.

    Members of every user group granted this project group gain access to the project (unless it is archived).

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every project in the group.

    **Request:** form field `project_hash`. Idempotent: re-adding a current or previously removed project
    (re)activates the assignment and returns 200.

    **Responses:** 400 missing `project_hash`; 401 missing, invalid or expired access token; 403 missing
    permission; 404 unknown project group or project.
    """
    target_project_hash = project_hash

    # Get project group
    project_group = handle_db_operation(
        lambda: get_project_group_by_hash(group_hash),
        error_context="get project group by hash",
        not_found_message=f"Project group not found: {mask_uuid(group_hash)}"
    )

    # Get target project
    target_project = handle_db_operation(
        lambda: get_project_by_hash(target_project_hash),
        error_context="get project by hash",
        not_found_message=f"Target project not found: {mask_uuid(target_project_hash)}"
    )

    # Get current user for audit trail
    current_user = handle_db_operation(
        lambda: get_user_by_hash(session_data.user_hash),
        error_context="get user for assignment",
        not_found_message=f"User not found: {mask_uuid(session_data.user_hash)}"
    )

    # Assign project to group
    assignment_result = handle_db_operation(
        lambda: assign_project_to_group(
            target_project.id,
            project_group.id,
            assigned_by=current_user.id
        ),
        error_context="assign project to permission group"
    )

    if not assignment_result:
        raise InternalError(
            message="Assignment failed",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"operation": "assign_project_to_group"}
        )

    assignment_info = {
        "project": {
            "project_hash": target_project.project_hash,
            "project_name": target_project.project_name
        },
        "group": {
            "group_hash": project_group.group_hash,
            "group_name": project_group.group_name
        },
        "assigned_by": current_user.username
    }

    return AssignProjectToGroupResponse(
        success=True,
        message=f"Project \"{target_project.project_name}\" assigned to group \"{project_group.group_name}\"",
        assignment=assignment_info
    )


@router.delete("/{group_hash}/projects/{project_hash}", response_model=RemoveProjectFromGroupResponse)
@group_authorization("project", "remove")
async def remove_project_from_group_endpoint(
        group_hash: str = Path(..., description="Project group hash."),
        project_hash: str = Path(..., description="Hash of the project to remove from the group."),
        session_data=Depends(require_admin)
) -> RemoveProjectFromGroupResponse:
    """
    Remove a project from a project group.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token` HttpOnly cookie); the
    caller must be root or an admin assigned to every project in the group.

    Returns 200 even if the project was not in the group. Active sessions scoped to this project are then
    revoked (with their refresh-token families) for users of the group who can no longer reach it through
    another chain.

    **Responses:** 401 missing, invalid or expired access token; 403 missing permission; 404 unknown project
    group or project.
    """
    # Get project group
    project_group = handle_db_operation(
        lambda: get_project_group_by_hash(group_hash),
        error_context="get project group by hash",
        not_found_message=f"Project group not found: {mask_uuid(group_hash)}"
    )

    # Get project
    project = handle_db_operation(
        lambda: get_project_by_hash(project_hash),
        error_context="get project by hash",
        not_found_message=f"Project not found: {mask_uuid(project_hash)}"
    )

    # Get current user for audit trail
    current_user = handle_db_operation(
        lambda: get_user_by_hash(session_data.user_hash),
        error_context="get user for removal",
        not_found_message=f"User not found: {mask_uuid(session_data.user_hash)}"
    )

    affected_users = handle_db_operation(
        lambda: get_users_with_access_to_project_group(project_group.id),
        error_context="get users with access to project group before project removal",
        default_return=[]
    )
    affected_user_ids = [user.id for user in affected_users]

    # Remove project from group
    success = handle_db_operation(
        lambda: remove_project_from_group(project.id, project_group.id, removed_by=current_user.id),
        error_context="remove project from permission group"
    )
    
    if success:
        revoke_project_sessions_losing_access(
            user_ids=affected_user_ids,
            project_ids=[project.id],
            reason="project_removed_from_group",
        )
        return RemoveProjectFromGroupResponse(
            success=True,
            message=f"Project \"{project.project_name}\" removed from group \"{project_group.group_name}\""
        )
    else:
        raise InternalError(
            message="Removal failed",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={"operation": "remove_project_from_group"}
        )
