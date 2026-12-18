"""
Unified Decorators for Logging and Error Handling

Provides decorators for automatic logging and error handling in API endpoints.
"""

import logging
import os
import time
import traceback
import uuid
from typing import Callable, Optional, Any, Dict
from functools import wraps
from datetime import datetime, timezone
from inspect import signature

from fastapi import Request, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials

from src.Util.log_context_models import LogContext, UnauthenticatedLogContext, OperationMetadata
from src.Util.error_handler import (
    AppException, InternalError, AuthenticationError, ErrorCode,
    build_error_response, log_error, sanitize_error_message
)
from src.Util.activity_logger import ActivityLogger, ActivityType
from src.Util.auth_perf import log_auth_timing
from src.Util.db import validate_session, get_user_by_hash

logger = logging.getLogger(__name__)

# Phase 2.2: Feature flag for request.state pass-through
REQUEST_STATE_PASSTHROUGH = os.environ.get("REQUEST_STATE_PASSTHROUGH", "true").lower() in ("true", "1", "yes")

# Phase 2.3: Feature flag for async activity logging via BackgroundTasks
ASYNC_ACTIVITY_LOGGING = os.environ.get("ASYNC_ACTIVITY_LOGGING", "true").lower() in ("true", "1", "yes")


async def _extract_project_hash_from_call(kwargs: Dict[str, Any]) -> Optional[str]:
    """Extract submitted project_hash for protected server-side audit details."""
    candidate = kwargs.get("project_hash")
    if isinstance(candidate, str) and candidate:
        return candidate

    request = kwargs.get("request")
    if request is None:
        return None

    try:
        form = await request.form()
    except Exception:
        return None

    candidate = form.get("project_hash") if form is not None else None
    return candidate if isinstance(candidate, str) and candidate else None


# A failed sign-in or project switch gets its own catalog type (severity `warning`), so the
# activity log does not list it as done and the security-events feed, which reads warning and
# critical activity rows, includes it. Both decorators apply this map to their failure rows.
_FAILURE_ACTIVITY_TYPES = {
    ActivityType.USER_LOGIN: ActivityType.USER_LOGIN_FAILED,
    ActivityType.PROJECT_SWITCHED: ActivityType.PROJECT_SWITCH_FAILED,
}


def _failure_activity_type(activity_type: ActivityType) -> str:
    return _FAILURE_ACTIVITY_TYPES.get(activity_type, activity_type).value


# request.state flag. A handler sets it, through mark_activity_not_performed, when it answers
# normally but did not do what its activity type names: a neutral 202 for an email it did
# not queue, or an idempotent replay of a request already logged.
ACTIVITY_NOT_PERFORMED_STATE = "activity_not_performed"


def mark_activity_not_performed(request: Optional[Request]) -> None:
    """Make log_and_handle_errors skip the success row for this request."""
    if request is not None:
        setattr(request.state, ACTIVITY_NOT_PERFORMED_STATE, True)


def _operation_performed(request: Optional[Request], result: Any) -> bool:
    """Whether a handler that returned without raising did what its activity type names."""
    # A handler that refuses by returning a response, such as a 429 with Retry-After, did
    # nothing. Only an exception produces a failure row, so this writes no row at all.
    if isinstance(result, Response) and result.status_code >= 400:
        return False
    if request is None:
        return True
    return getattr(request.state, ACTIVITY_NOT_PERFORMED_STATE, False) is not True


def _verified_project_id(request: Optional[Request]) -> Optional[str]:
    """The single project the operation checked access to, if the handler named one."""
    candidate = getattr(request.state, "audit_affected_project_id", None) if request is not None else None
    return candidate if isinstance(candidate, str) and candidate else None


# Parameter the decorators inject themselves; it is never a request input.
INJECTED_LOG_CONTEXT_PARAMETER = "log_context"


def _resolved_signature(func: Callable):
    """Return ``func``'s signature as FastAPI should see it.

    FastAPI resolves string annotations (``from __future__ import annotations``)
    against the endpoint's ``__globals__``; for a ``@wraps`` wrapper that is this
    module, so route-local request models become unresolved ForwardRefs, get
    treated as query params, and break ``/openapi.json``. Publishing the resolved
    signature as ``__signature__`` makes FastAPI see the real types.

    ``log_context`` is left out because the decorators inject it. Published, a
    ``LogContext = None`` default becomes an optional JSON body (even on GET), an
    untyped default becomes a query parameter, and form bodies gain a field.
    """
    try:
        resolved = signature(func, eval_str=True)
    except Exception:
        resolved = signature(func)
    return resolved.replace(parameters=[
        parameter for parameter in resolved.parameters.values()
        if parameter.name != INJECTED_LOG_CONTEXT_PARAMETER
    ])


def log_and_handle_errors(
    operation_name: str,
    activity_type: Optional[ActivityType] = None,
    log_success: bool = True,
    log_args: bool = False,
    require_auth: bool = True
):
    """
    Unified decorator for logging and error handling in authenticated endpoints.
    
    This decorator:
    - Validates user session and extracts user context
    - Logs the operation with detailed context
    - Handles errors with proper logging and sanitization
    - Returns standardized error responses
    
    Args:
        operation_name: Name of the operation (for logging)
        activity_type: ActivityType enum value for activity logging
        log_success: Whether to log successful operations
        log_args: Whether to log function arguments (be careful with sensitive data)
        require_auth: Whether authentication is required
        
    Usage:
        @router.get("/users/{user_hash}")
        @log_and_handle_errors(
            operation_name="get_user_details",
            activity_type=ActivityType.ADMIN_ACTION,
            log_success=True
        )
        async def get_user_details(
            user_hash: str,
            credentials: HTTPAuthorizationCredentials = Depends(security)
        ):
            # Your endpoint logic
            return result
    """
    def decorator(func: Callable) -> Callable:
        accepts_log_context = INJECTED_LOG_CONTEXT_PARAMETER in signature(func).parameters

        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            log_context = None
            start_time = datetime.now(timezone.utc)
            request_id = str(uuid.uuid4())
            
            try:
                # Extract credentials from kwargs if available
                credentials = kwargs.get('credentials')
                request = kwargs.get('request')
                
                # Build log context
                if require_auth and credentials:
                    t_auth = time.monotonic()
                    
                    # Validate session and get user info
                    access_token = credentials.credentials

                    # Phase 2.2b: Try request.state.session_validation first (set by AuthContextMiddleware)
                    if REQUEST_STATE_PASSTHROUGH and request is not None:
                        session_data = getattr(request.state, 'session_validation', None)
                        if session_data is None:
                            logger.debug("AUTH_PERF|decorator_state_miss|fallback_to_direct")
                            session_data = validate_session(access_token)
                    else:
                        session_data = validate_session(access_token)
                    
                    if not session_data:
                        raise AuthenticationError(
                            message="Invalid or expired session",
                            error_code=ErrorCode.SESSION_INVALID
                        )
                    
                    # Phase 1.2b: Build LogContext from session_data directly
                    # EnhancedUserLogin now carries username (via Phase 1.2a), so
                    # we no longer need the redundant get_user_by_hash() call.
                    # Fallback: if session_data lacks username (non-EnhancedUserLogin
                    # edge case, e.g. raw dict), fall through to get_user_by_hash.
                    if hasattr(session_data, 'username'):
                        log_context = LogContext(
                            user_id=session_data.user_id,
                            user_hash=session_data.user_hash,
                            username=session_data.username,
                            project_id=session_data.project_id if hasattr(session_data, 'project_id') else None,
                            project_hash=session_data.project_hash if hasattr(session_data, 'project_hash') else None,
                            ip_address=request.client.host if request and hasattr(request, 'client') else None,
                            user_agent=request.headers.get('user-agent') if request else None,
                            endpoint=func.__name__,
                            method=request.method if request else None,
                            request_id=request_id,
                            timestamp=start_time
                        )
                    else:
                        # Fallback: original behavior using get_user_by_hash
                        user_data = get_user_by_hash(session_data.user_hash)
                        log_context = LogContext(
                            user_id=session_data.user_id if hasattr(session_data, 'user_id') else user_data.id if user_data else None,
                            user_hash=session_data.user_hash,
                            username=user_data.username if user_data else None,
                            project_id=session_data.project_id if hasattr(session_data, 'project_id') else None,
                            project_hash=session_data.project_hash if hasattr(session_data, 'project_hash') else None,
                            ip_address=request.client.host if request and hasattr(request, 'client') else None,
                            user_agent=request.headers.get('user-agent') if request else None,
                            endpoint=func.__name__,
                            method=request.method if request else None,
                            request_id=request_id,
                            timestamp=start_time
                        )
                    
                    log_auth_timing(logger, "decorator_auth", time.monotonic() - t_auth)
                    
                    # Inject log_context into kwargs for the function to use if needed
                    kwargs['log_context'] = log_context
                
                # Log operation start
                logger.info(
                    f"Operation started: {operation_name}",
                    extra={
                        "operation": operation_name,
                        "request_id": request_id,
                        "user_id": log_context.user_id if log_context else None,
                        "user_hash": log_context.user_hash if log_context else None,
                        "endpoint": func.__name__
                    }
                )
                
                # FastAPI never supplies log_context (see _resolved_signature); without
                # an authenticated context the handler gets None unless a caller passed one.
                if accepts_log_context:
                    kwargs.setdefault(INJECTED_LOG_CONTEXT_PARAMETER, log_context)

                # Execute the function
                result = await func(*args, **kwargs)
                
                # Log successful operation
                if log_success and log_context:
                    affected_project_id = getattr(request.state, "audit_affected_project_id", None) if request else None
                    duration = (datetime.now(timezone.utc) - start_time).total_seconds()
                    
                    # Phase 2.3: Log to activity logger — async via BackgroundTasks if available
                    if activity_type and _operation_performed(request, result):
                        if ASYNC_ACTIVITY_LOGGING:
                            background_tasks = kwargs.get('background_tasks')
                            if background_tasks is not None:
                                background_tasks.add_task(
                                    ActivityLogger.log_activity,
                                    user_id=log_context.user_id,
                                    activity_type=activity_type.value,
                                    details={
                                        "operation": operation_name,
                                        "success": True,
                                        "duration_seconds": duration,
                                        "request_id": request_id
                                    },
                                    project_id=log_context.project_id,
                                    affected_project_id=affected_project_id,
                                    ip_address=log_context.ip_address,
                                    user_agent=log_context.user_agent
                                )
                            else:
                                # Fallback: synchronous (no BackgroundTasks available)
                                ActivityLogger.log_activity(
                                    user_id=log_context.user_id,
                                    activity_type=activity_type.value,
                                    details={
                                        "operation": operation_name,
                                        "success": True,
                                        "duration_seconds": duration,
                                        "request_id": request_id
                                    },
                                    project_id=log_context.project_id,
                                    affected_project_id=affected_project_id,
                                    ip_address=log_context.ip_address,
                                    user_agent=log_context.user_agent
                                )
                        else:
                            # Feature flag disabled: synchronous
                            ActivityLogger.log_activity(
                                user_id=log_context.user_id,
                                activity_type=activity_type.value,
                                details={
                                    "operation": operation_name,
                                    "success": True,
                                    "duration_seconds": duration,
                                    "request_id": request_id
                                },
                                project_id=log_context.project_id,
                                affected_project_id=affected_project_id,
                                ip_address=log_context.ip_address,
                                user_agent=log_context.user_agent
                            )
                    
                    logger.info(
                        f"Operation completed: {operation_name}",
                        extra={
                            "operation": operation_name,
                            "request_id": request_id,
                            "user_id": log_context.user_id,
                            "duration_seconds": duration,
                            "success": True
                        }
                    )
                
                return result
                
            except AppException as e:
                # Handle known application exceptions
                duration = (datetime.now(timezone.utc) - start_time).total_seconds()
                
                # Log the error
                log_error(e, context={
                    "operation": operation_name,
                    "request_id": request_id,
                    "user_id": log_context.user_id if log_context else None,
                    "user_hash": log_context.user_hash if log_context else None,
                    "duration_seconds": duration
                })
                
                # Log to activity logger
                if activity_type and log_context:
                    ActivityLogger.log_activity(
                        user_id=log_context.user_id,
                        activity_type=_failure_activity_type(activity_type),
                        details={
                            "operation": operation_name,
                            "success": False,
                            "error_code": e.error_code.value,
                            "error_message": e.message,
                            "duration_seconds": duration,
                            "request_id": request_id
                        },
                        project_id=log_context.project_id,
                        ip_address=log_context.ip_address if log_context else None,
                        user_agent=log_context.user_agent if log_context else None
                    )
                
                raise  # Re-raise to be handled by FastAPI exception handler

            except HTTPException:
                # An HTTPException carries an intended status (e.g. 401 "Token
                # expired" from JWT validation, or a 4xx raised by the handler).
                # Let FastAPI's handler return that status — never mask it as a
                # 500 InternalError.
                raise

            except Exception as e:
                # Handle unexpected exceptions
                duration = (datetime.now(timezone.utc) - start_time).total_seconds()
                
                logger.error(
                    f"Unexpected error in {operation_name}: {sanitize_error_message(str(e))}",
                    exc_info=True,
                    extra={
                        "operation": operation_name,
                        "request_id": request_id,
                        "user_id": log_context.user_id if log_context else None,
                        "duration_seconds": duration,
                        "traceback": traceback.format_exc()
                    }
                )
                
                # Log to activity logger
                if activity_type and log_context:
                    ActivityLogger.log_activity(
                        user_id=log_context.user_id,
                        activity_type=_failure_activity_type(activity_type),
                        details={
                            "operation": operation_name,
                            "success": False,
                            "error": "Internal error",
                            "duration_seconds": duration,
                            "request_id": request_id
                        },
                        project_id=log_context.project_id,
                        ip_address=log_context.ip_address if log_context else None,
                        user_agent=log_context.user_agent if log_context else None
                    )
                
                # Wrap in InternalError and raise
                raise InternalError(
                    message=f"Error during {operation_name}",
                    error_code=ErrorCode.INTERNAL_ERROR,
                    details={"operation": operation_name, "request_id": request_id},
                    original_error=e
                )
        
        async_wrapper.__signature__ = _resolved_signature(func)
        return async_wrapper
    
    return decorator


def log_unauthenticated_operation(
    operation_name: str,
    activity_type: Optional[ActivityType] = None,
    log_success: bool = True,
    extract_username: Optional[Callable] = None
):
    """
    Decorator for logging and error handling in unauthenticated endpoints (login, register, etc.)
    
    This decorator:
    - Logs the operation with available context (IP, user agent)
    - Handles errors with proper logging
    - Returns standardized error responses
    
    Args:
        operation_name: Name of the operation (for logging)
        activity_type: ActivityType enum value for activity logging
        log_success: Whether to log successful operations
        extract_username: Optional function to extract username from args/kwargs
        
    Usage:
        @router.post("/auth/login")
        @log_unauthenticated_operation(
            operation_name="user_login",
            activity_type=ActivityType.USER_LOGIN,
            extract_username=lambda *args, **kwargs: kwargs.get('username')
        )
        async def login(
            username: str = Form(...),
            password: str = Form(...),
            request: Request = None
        ):
            # Your login logic
            return result
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            start_time = datetime.now(timezone.utc)
            request_id = str(uuid.uuid4())
            username = None
            
            try:
                # Extract request for IP and user agent
                request = kwargs.get('request')
                
                # Extract username if function provided
                if extract_username:
                    try:
                        username = extract_username(*args, **kwargs)
                    except:
                        username = None
                
                # Build unauthenticated log context
                log_context = UnauthenticatedLogContext(
                    ip_address=request.client.host if request and hasattr(request, 'client') else None,
                    user_agent=request.headers.get('user-agent') if request else None,
                    endpoint=func.__name__,
                    method=request.method if request else None,
                    request_id=request_id,
                    timestamp=start_time,
                    username=username
                )
                
                # Log operation start
                logger.info(
                    f"Unauthenticated operation started: {operation_name}",
                    extra={
                        "operation": operation_name,
                        "request_id": request_id,
                        "username": username,
                        "ip_address": log_context.ip_address,
                        "endpoint": func.__name__
                    }
                )
                
                # Inject log_context into kwargs for the function to use if needed
                kwargs['log_context'] = log_context
                
                # Execute the function
                result = await func(*args, **kwargs)
                
                # Log successful operation
                if log_success:
                    duration = (datetime.now(timezone.utc) - start_time).total_seconds()
                    
                    logger.info(
                        f"Unauthenticated operation completed: {operation_name}",
                        extra={
                            "operation": operation_name,
                            "request_id": request_id,
                            "username": username,
                            "duration_seconds": duration,
                            "success": True
                        }
                    )
                    
                    # Log to activity logger if user_id is available in result
                    if activity_type:
                        user_id = None
                        project_id = None
                        
                        # Handle both Pydantic models and dicts
                        if isinstance(result, dict):
                            user_id = result.get('user_id')
                            project_id = result.get('project_id')
                            if not user_id and 'user' in result and isinstance(result['user'], dict):
                                user_id = str(result['user'].get('id') or result['user'].get('user_id'))
                        elif hasattr(result, 'user_id'):
                            # Pydantic model with user_id attribute
                            user_id = getattr(result, 'user_id', None)
                            # Try to get project_id from project object or directly
                            if hasattr(result, 'project') and result.project:
                                if hasattr(result.project, 'id'):
                                    project_id = result.project.id
                                elif isinstance(result.project, dict):
                                    project_id = result.project.get('id')
                        
                        if user_id:
                            # A sign-in names the project it checked access to (the responses
                            # carry no project id). The row then shows in that project's feed.
                            affected_project_id = _verified_project_id(request)
                            ActivityLogger.log_activity(
                                user_id=str(user_id),
                                activity_type=activity_type.value,
                                details={
                                    "operation": operation_name,
                                    "success": True,
                                    "duration_seconds": duration,
                                    "request_id": request_id
                                },
                                project_id=project_id or affected_project_id,
                                affected_project_id=affected_project_id,
                                ip_address=log_context.ip_address,
                                user_agent=log_context.user_agent
                            )
                
                return result
                
            except AppException as e:
                # Handle known application exceptions
                duration = (datetime.now(timezone.utc) - start_time).total_seconds()
                
                # Log the error
                log_error(e, context={
                    "operation": operation_name,
                    "request_id": request_id,
                    "username": username,
                    "duration_seconds": duration
                })
                
                # Log failed attempt to activity logger
                if activity_type:
                    details = {
                        "operation": operation_name,
                        "success": False,
                        "error_code": e.error_code.value,
                        "error_message": e.message,
                        "duration_seconds": duration,
                        "request_id": request_id,
                        "username": username
                    }
                    attempted_project_hash = await _extract_project_hash_from_call(kwargs)
                    if attempted_project_hash:
                        details["project_hash"] = attempted_project_hash

                    ActivityLogger.log_activity(
                        user_id=None,
                        activity_type=_failure_activity_type(activity_type),
                        details=details,
                        ip_address=kwargs.get('request').client.host if kwargs.get('request') and hasattr(kwargs.get('request'), 'client') else None,
                        user_agent=kwargs.get('request').headers.get('user-agent') if kwargs.get('request') else None
                    )
                
                raise  # Re-raise to be handled by FastAPI exception handler

            except HTTPException:
                # An HTTPException carries an intended status (e.g. 401 "Token
                # expired" from JWT validation, or a 4xx raised by the handler).
                # Let FastAPI's handler return that status — never mask it as a
                # 500 InternalError.
                raise

            except Exception as e:
                # Handle unexpected exceptions
                duration = (datetime.now(timezone.utc) - start_time).total_seconds()
                
                logger.error(
                    f"Unexpected error in {operation_name}: {sanitize_error_message(str(e))}",
                    exc_info=True,
                    extra={
                        "operation": operation_name,
                        "request_id": request_id,
                        "username": username,
                        "duration_seconds": duration,
                        "traceback": traceback.format_exc()
                    }
                )
                
                # Log to activity logger
                if activity_type:
                    ActivityLogger.log_activity(
                        user_id=None,
                        activity_type=_failure_activity_type(activity_type),
                        details={
                            "operation": operation_name,
                            "success": False,
                            "error": "Internal error",
                            "duration_seconds": duration,
                            "request_id": request_id,
                            "username": username
                        },
                        ip_address=kwargs.get('request').client.host if kwargs.get('request') and hasattr(kwargs.get('request'), 'client') else None,
                        user_agent=kwargs.get('request').headers.get('user-agent') if kwargs.get('request') else None
                    )
                
                # Wrap in InternalError and raise
                raise InternalError(
                    message=f"Error during {operation_name}",
                    error_code=ErrorCode.INTERNAL_ERROR,
                    details={"operation": operation_name, "request_id": request_id},
                    original_error=e
                )
        
        async_wrapper.__signature__ = _resolved_signature(func)
        return async_wrapper
    
    return decorator


def log_operation_details(
    user_id: str,
    operation: OperationMetadata,
    log_context: Optional[LogContext] = None
):
    """
    Helper function to log detailed operation information.
    
    Use this within your endpoint functions to log specific operation details.
    
    Args:
        user_id: User performing the operation
        operation: OperationMetadata with operation details
        log_context: Optional LogContext from the decorator
        
    Usage:
        @log_and_handle_errors("update_user", ActivityType.USER_UPDATE)
        async def update_user(
            user_hash: str,
            data: dict,
            credentials: HTTPAuthorizationCredentials = Depends(security),
            log_context: LogContext = None
        ):
            # ... perform update ...
            
            # Log the specific changes
            log_operation_details(
                user_id=log_context.user_id,
                operation=OperationMetadata(
                    operation_name="update_user",
                    target_resource=user_hash,
                    target_resource_type="user",
                    changes={"email": "new@email.com"}
                ),
                log_context=log_context
            )
            
            return result
    """
    logger.info(
        f"Operation details: {operation.operation_name}",
        extra={
            "operation": operation.operation_name,
            "user_id": user_id,
            "target_resource": operation.target_resource,
            "target_resource_type": operation.target_resource_type,
            "changes": operation.changes,
            "additional_data": operation.additional_data,
            "request_id": log_context.request_id if log_context else None
        }
    )
