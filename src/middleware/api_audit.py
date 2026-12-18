"""
API Audit Middleware

Automatically logs ALL API requests and responses to api_audit_log table.
Runs logging in background tasks to avoid blocking requests.
"""

import json
import time
import logging
from typing import Callable, Optional, Dict, Any
from fastapi import Request, BackgroundTasks
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from starlette.routing import Match
from starlette.types import ASGIApp, Receive, Scope, Send

from src.Util.api_audit_logger import (
    APIAuditLogger,
    generate_audit_id,
    generate_request_id
)
from src.Util.audit_paths import audit_path_digest
from src.Util.audit_session_id import audit_session_id
from src.Util.auth_constants import PATREON_WEBHOOK_ROUTE
from src.mcp_auth import is_protocol_request
from src.middleware.body_limit import (
    MAX_AUDIT_CAPTURE_BYTES,
    RequestBodyLimitMiddleware,
    RequestBodyState,
    payload_too_large_response,
    request_body_state,
)

logger = logging.getLogger(__name__)

# Error bodies are standard JSON envelopes; anything larger is not buffered for the audit row.
_MAX_AUDITED_ERROR_BODY_BYTES = 64 * 1024


class APIAuditMiddleware(BaseHTTPMiddleware):
    """
    Middleware to automatically log all API requests and responses.
    
    Features:
    - Logs every HTTP request/response to api_audit_log table
    - Filters sensitive data (passwords, tokens, etc.)
    - Runs logging as background tasks (non-blocking)
    - Extracts user context from request.state (set by auth middleware)
    - Automatically flags security events
    - Generates searchable tags
    
    Usage:
        app = FastAPI()
        app.add_middleware(APIAuditMiddleware)
    
    Note: This middleware should be added AFTER authentication middleware
    so it can access user context from request.state
    """
    
    def __init__(self, app: ASGIApp, **kwargs):
        super().__init__(app, **kwargs)
        # Keep standalone uses bounded too; production has an earlier guard.
        self._standalone_body_limit = RequestBodyLimitMiddleware(super().__call__)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and request_body_state(scope) is None:
            await self._standalone_body_limit(scope, receive, send)
        else:
            await super().__call__(scope, receive, send)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Process request and log to audit trail.
        
        Args:
            request: Incoming HTTP request
            call_next: Next middleware/endpoint in chain
            
        Returns:
            Response from endpoint
        """
        # Check if this request should be logged
        if is_protocol_request(request) or request.url.path.startswith("/admin/mcp/"):
            # The generic audit captures bodies and redirects, including one-time OAuth credentials.
            return await call_next(request)
        should_log = APIAuditLogger.should_log_request(request.url.path, request.method)
        logger.debug("API audit: %s enabled=%s", request.method, should_log)
        
        if not should_log:
            return await call_next(request)
        
        # Generate unique IDs
        audit_id = generate_audit_id()
        request_id = request.headers.get("X-Request-ID", generate_request_id())
        
        # Start timing. A monotonic clock: a wall-clock step would skew the duration.
        start_time = time.perf_counter()
        
        # Extract user context (set by authentication middleware)
        user_id = None
        user_type = None
        session_id = None
        project_id = None
        auth_method = "session"  # Default for authenticated session traffic
        
        if hasattr(request.state, 'user'):
            user = request.state.user
            user_id = getattr(user, 'id', None)
            user_type = getattr(user, 'user_type', None)
        
        if hasattr(request.state, 'session_id'):
            # Never store token bytes: reduce to the session_id claim or a keyed hash
            session_id = audit_session_id(request.state.session_id)
        
        if hasattr(request.state, 'project_id'):
            project_id = request.state.project_id
        
        path = str(request.url.path)

        if APIAuditLogger.is_oauth_path(path):
            auth_method = "oauth"
        elif self._is_patreon_webhook_path(path):
            auth_method = "webhook"
        elif self._is_patreon_internal_entitlements_path(path):
            auth_method = "api_key"
        elif self._is_stripe_webhook_path(path):
            auth_method = "webhook"
        elif self._is_billing_internal_path(path):
            auth_method = "api_key"
        elif hasattr(request.state, 'auth_method'):
            auth_method = request.state.auth_method
        else:
            auth_method = self._infer_auth_method(path, user_id=user_id, session_id=session_id)
        
        # Get client IP address
        client_ip = self._get_client_ip(request)
        
        # Drop the raw Referer and query before constructing any audit record.
        user_agent = request.headers.get("user-agent")
        request_headers = APIAuditLogger.filter_headers(dict(request.headers))
        
        # Capture only bytes read normally by parsers/handlers. Never force a
        # complete-body read or replace BaseHTTPMiddleware's cached receive.
        body_state = request_body_state(request.scope)
        body_excluded = self._is_raw_body_audit_excluded(path)
        captures_body = request.method in {"POST", "PUT", "PATCH", "DELETE"}
        body_state.capture_enabled = captures_body and not body_excluded
        request_body = {"_note": "Request body excluded from audit"} if captures_body and body_excluded else None
        
        route_pattern = self._route_pattern(request)
        
        # Log request start immediately (more reliable than background tasks)
        logger.info("API audit: %s %s", request.method, route_pattern or "/<unmatched>")
        APIAuditLogger.log_request(
            audit_id=audit_id,
            request_id=request_id,
            http_method=request.method,
            endpoint_path=route_pattern or "/<unmatched>",
            route_pattern=route_pattern,
            user_id=user_id,
            user_type=user_type,
            session_id=session_id,
            request_headers=request_headers,
            request_body=request_body,
            request_query=None,
            request_size_bytes=body_state.received_bytes,
            client_ip=client_ip,
            user_agent=user_agent,
            referer=None,
            project_id=project_id,
            metadata=None,
            auth_method=auth_method,
            endpoint_digest=audit_path_digest(path) if route_pattern and "{" in route_pattern else None,
        )
        
        # Process request
        try:
            response = await call_next(request)
            if body_state.exceeded:
                response = payload_too_large_response(request.scope)
            
            # Calculate duration
            duration_ms = int((time.perf_counter() - start_time) * 1000)

            # Get response status
            status_code = response.status_code
            
            # Extract error information if present
            error_code = None
            error_message = None
            response_body_data = None
            
            # Try to read response body for error details (only for errors)
            if status_code >= 400:
                try:
                    response_body = await self._read_error_body(response)
                    if response_body:
                        try:
                            response_body_data = json.loads(response_body.decode('utf-8'))
                            # Extract error details from standardized error response
                            if isinstance(response_body_data, dict) and 'error' in response_body_data:
                                error_info = response_body_data['error']
                                if isinstance(error_info, dict):
                                    error_code = error_info.get('code')
                                    error_message = error_info.get('message')
                        except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
                            # Body is not JSON or can't be decoded, skip
                            pass
                except Exception as e:
                    logger.debug(f"Could not extract error details from response: {e}")
            
            # Extract resource info from path
            resource_type, resource_id = APIAuditLogger.extract_resource_info(
                path,
                request.method
            )
            
            # Determine if this is a security event
            is_security = APIAuditLogger.is_security_event(
                path,
                request.method,
                status_code,
                user_type
            ) or self._is_route_specific_security_event(path, status_code)
            
            # Generate tags
            tags = APIAuditLogger.generate_tags(
                path,
                request.method,
                status_code,
                user_type
            )
            tags = self._add_route_specific_tags(path, tags, status_code=status_code)
            
            # Get response headers
            response_headers = APIAuditLogger.filter_headers(dict(response.headers))
            
            # Get response size (estimate)
            response_size_bytes = 0
            if 'content-length' in response_headers:
                try:
                    response_size_bytes = int(response_headers['content-length'])
                except (ValueError, TypeError):
                    pass
            
            # Create background task for response logging
            async def log_response_task():
                # Log error response body for debugging (filtered)
                filtered_response_body = None
                if status_code >= 400 and response_body_data:
                    filtered_response_body = APIAuditLogger.filter_sensitive_data(response_body_data)
                
                APIAuditLogger.log_response(
                    audit_id=audit_id,
                    response_status=status_code,
                    response_body=filtered_response_body,  # Log error responses for debugging
                    response_headers=response_headers,
                    response_size_bytes=response_size_bytes,
                    error_code=error_code,
                    error_message=error_message,
                    target_resource_type=resource_type,
                    target_resource_id=resource_id,
                    tags=tags,
                    security_event=is_security,
                    affected_project_id=getattr(request.state, "audit_affected_project_id", None)
                    if 200 <= status_code < 300 else None,
                    api_key_actor=getattr(request.state, "audit_api_key_actor", None),
                    duration_ms=duration_ms,
                    **self._request_capture(body_state, captures_body, body_excluded),
                )
            
            # Add response logging to background tasks
            if hasattr(response, 'background') and response.background:
                # Add to existing background tasks
                response.background.add_task(log_response_task)
            else:
                # Create new background tasks
                background = BackgroundTasks()
                background.add_task(log_response_task)
                response.background = background
            
            return response
            
        except Exception as e:
            # Log failed request
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            
            # Extract error info
            status_code = 413 if body_state.exceeded else 500
            error_code = "VAL_3010" if body_state.exceeded else type(e).__name__
            error_message = "Request payload is too large" if body_state.exceeded else APIAuditLogger.sanitize_sensitive_text(str(e))
            
            # Get resource info
            resource_type, resource_id = APIAuditLogger.extract_resource_info(
                path,
                request.method
            )
            
            # Flag as security event if it's an auth error
            is_security = APIAuditLogger.is_security_event(
                path,
                request.method,
                status_code,
                user_type,
            ) or self._is_route_specific_security_event(path, status_code) or (
                'auth' in error_code.lower() or
                'permission' in error_code.lower() or
                'unauthorized' in error_code.lower()
            )
            
            # Generate tags for failed request
            tags = APIAuditLogger.generate_tags(
                path,
                request.method,
                status_code,
                user_type
            )
            tags.append('exception')
            tags = self._add_route_specific_tags(path, tags, status_code=status_code)
            
            # Log the error response immediately (before re-raising)
            try:
                APIAuditLogger.log_response(
                    audit_id=audit_id,
                    response_status=status_code,
                    response_body=None,
                    response_headers={},
                    response_size_bytes=0,
                    error_code=error_code,
                    error_message=error_message,
                    target_resource_type=resource_type,
                    target_resource_id=resource_id,
                    tags=tags,
                    security_event=is_security,
                    api_key_actor=getattr(request.state, "audit_api_key_actor", None),
                    duration_ms=duration_ms,
                    **self._request_capture(body_state, captures_body, body_excluded),
                )
            except Exception as log_error:
                logger.error(f"Failed to log error response: {log_error}")
            
            # Re-raise the exception
            raise

    @staticmethod
    def _request_capture(state: RequestBodyState, captures_body: bool, excluded: bool) -> Dict[str, Any]:
        body = None
        capture_status = "not_requested"
        if captures_body:
            if excluded:
                capture_status = "excluded"
                body = {"_note": "Request body excluded from audit"}
            elif state.exceeded:
                capture_status = "request_limit"
                body = {"_note": "Request body omitted: exceeds request size limit"}
            elif state.capture_truncated:
                capture_status = "audit_limit"
                body = {"_note": "Request body omitted: exceeds 64 KiB audit limit"}
            elif not state.complete:
                capture_status = "incomplete"
                body = {"_note": "Request body not fully read; omitted from audit"}
            elif state.capture:
                try:
                    body = APIAuditLogger.filter_sensitive_data(json.loads(state.capture.decode("utf-8")))
                    capture_status = "complete"
                    # Redaction/JSON escaping can expand a small input.
                    if len(json.dumps(body).encode("utf-8")) > MAX_AUDIT_CAPTURE_BYTES:
                        capture_status = "audit_limit"
                        body = {"_note": "Request body omitted: exceeds 64 KiB audit limit"}
                except (ValueError, UnicodeDecodeError, RecursionError):
                    capture_status = "non_json"
                    body = {"_note": "Non-JSON body"}
            else:
                capture_status = "complete"
        return {
            "request_body": body,
            "request_size_bytes": state.received_bytes,
            "request_metadata": {"body_complete": state.complete, "body_capture": capture_status},
        }
    
    @staticmethod
    def _route_pattern(request: Request) -> Optional[str]:
        """Path template of the route that will serve the request.

        Routing runs after this middleware, so `scope["route"]` is not set yet: match the
        app's routes the way the router will. A method mismatch still names the template.
        """

        partial = None
        for route in getattr(getattr(request.scope.get("app"), "router", None), "routes", ()):
            try:
                match, _ = route.matches(request.scope)
            except Exception:
                continue
            if match == Match.FULL:
                return getattr(route, "path", None)
            if match == Match.PARTIAL and partial is None:
                partial = getattr(route, "path", None)
        return partial

    @staticmethod
    async def _read_error_body(response: Response) -> Optional[bytes]:
        """Return a JSON error body, replaying it to the client when it arrives as a stream.

        `call_next` hands back a streamed response, so the body has to be drained and put
        back. Only JSON bodies up to `_MAX_AUDITED_ERROR_BODY_BYTES` are captured; a larger
        one is streamed on unchanged.
        """

        body = getattr(response, "body", None)
        if isinstance(body, (bytes, bytearray)):
            return bytes(body)
        iterator = getattr(response, "body_iterator", None)
        if iterator is None or not response.headers.get("content-type", "").startswith("application/json"):
            return None

        chunks: list[bytes] = []
        size = 0
        async for chunk in iterator:
            chunk = chunk.encode("utf-8") if isinstance(chunk, str) else bytes(chunk)
            chunks.append(chunk)
            size += len(chunk)
            if size > _MAX_AUDITED_ERROR_BODY_BYTES:
                break

        async def replay():
            for chunk in chunks:
                yield chunk
            if size > _MAX_AUDITED_ERROR_BODY_BYTES:
                async for chunk in iterator:
                    yield chunk

        response.body_iterator = replay()
        return b"".join(chunks) if size <= _MAX_AUDITED_ERROR_BODY_BYTES else None

    def _get_client_ip(self, request: Request) -> Optional[str]:
        """
        Extract client IP address from request.
        
        Args:
            request: HTTP request
            
        Returns:
            Client IP address or None
        """
        # Check for proxy headers first
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            # Take the first IP if multiple are present
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip
        
        # Fall back to direct client
        if request.client:
            return request.client.host
        
        return None

    def _is_raw_body_audit_excluded(self, path: str) -> bool:
        """Return True for provider webhook/token paths where raw body is sensitive."""
        normalized_path = self._normalize_path(path)
        return APIAuditLogger.is_raw_body_audit_excluded(normalized_path)

    def _infer_auth_method(self, path: str, user_id: Optional[str], session_id: Optional[str]) -> str:
        """Classify unauthenticated email-link/webhook flows for audit taxonomy."""
        normalized_path = self._normalize_path(path)
        if APIAuditLogger.is_oauth_path(normalized_path):
            return "oauth"
        if normalized_path.startswith("/webhooks/email") or self._is_patreon_webhook_path(normalized_path):
            return "webhook"
        if self._is_patreon_internal_entitlements_path(normalized_path):
            return "api_key"
        if self._is_stripe_webhook_path(normalized_path):
            return "webhook"
        if self._is_billing_internal_path(normalized_path):
            return "api_key"
        if APIAuditLogger.is_session_auth_security_path(normalized_path):
            return "session" if user_id or session_id else "anonymous"
        if normalized_path.startswith("/auth/email/") or normalized_path.startswith("/auth/password/reset"):
            return "email_link"
        if user_id or session_id:
            return "session"
        return "anonymous"

    def _normalize_path(self, path: str) -> str:
        """Normalize a request path without query parameters for route classification."""
        return (path or "").split("?", 1)[0].rstrip("/") or "/"

    def _is_patreon_webhook_path(self, path: str) -> bool:
        """Return True for the Patreon webhook route family."""
        normalized_path = self._normalize_path(path)
        return normalized_path == PATREON_WEBHOOK_ROUTE or normalized_path.startswith(f"{PATREON_WEBHOOK_ROUTE}/")

    def _is_patreon_internal_entitlements_path(self, path: str) -> bool:
        """Return True for internal Patreon entitlement S2S route paths."""
        normalized_path = self._normalize_path(path)
        parts = [part for part in normalized_path.strip("/").split("/") if part]
        return len(parts) >= 4 and parts[0] == "internal" and parts[1] == "users" and parts[3] == "entitlements"

    def _is_stripe_webhook_path(self, path: str) -> bool:
        """Return True for the Stripe webhook route family."""
        return APIAuditLogger.is_stripe_webhook_path(self._normalize_path(path))

    def _is_billing_internal_path(self, path: str) -> bool:
        """Return True for internal billing S2S route paths."""
        return APIAuditLogger.is_billing_internal_path(self._normalize_path(path))

    def _add_route_specific_tags(self, path: str, tags: list, status_code: int) -> list:
        """Add Patreon route tags without relying on new DB enum values."""
        deduped_tags = list(dict.fromkeys(tags))

        def add_tag(tag: str) -> None:
            if tag not in deduped_tags:
                deduped_tags.append(tag)

        if self._is_patreon_webhook_path(path):
            add_tag("patreon")
            add_tag("webhook")
            if status_code >= 400:
                add_tag("security_event")
        elif self._is_patreon_internal_entitlements_path(path):
            add_tag("patreon")
            add_tag("internal")
            add_tag("s2s")
            add_tag("api_key")
            if status_code in {401, 403}:
                add_tag("security_event")
        elif self._is_stripe_webhook_path(path):
            add_tag("billing")
            add_tag("stripe")
            add_tag("webhook")
            if status_code >= 400:
                add_tag("security_event")
        elif self._is_billing_internal_path(path):
            add_tag("billing")
            add_tag("internal")
            add_tag("s2s")
            add_tag("api_key")
            if status_code in {401, 403}:
                add_tag("security_event")

        return deduped_tags

    def _is_route_specific_security_event(self, path: str, status_code: int) -> bool:
        """Classify Patreon webhook/S2S auth failures as security events."""
        if self._is_patreon_webhook_path(path):
            return status_code >= 400
        if self._is_patreon_internal_entitlements_path(path):
            return status_code in {401, 403}
        if self._is_stripe_webhook_path(path):
            return status_code >= 400
        if self._is_billing_internal_path(path):
            return status_code in {401, 403}
        return False
