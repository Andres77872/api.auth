"""
API Audit Logger Utility

Provides async/background logging functions for API audit trail.
Works with the api_audit_log table and stored procedures.
"""

import json
import re
import time
import uuid
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime

from src.Util.db_config import get_connection
from src.Util.audit_session_id import audit_session_id
from src.Util.auth_perf import log_auth_timing
from src.Util.auth_constants import (
    BILLING_INTERNAL_ROUTE_PREFIX,
    BILLING_INTERNAL_PROJECT_ROUTE_PREFIX,
    BILLING_REDACTION_FIELD_NAMES,
    BILLING_REDACTION_HEADER_NAMES,
    OAUTH_REDACTION_FIELD_NAMES,
    PATREON_INTERNAL_ENTITLEMENTS_ROUTE_PREFIX,
    PATREON_REDACTION_FIELD_NAMES,
    PATREON_REDACTION_HEADER_NAMES,
    PATREON_WEBHOOK_ROUTE,
    STRIPE_WEBHOOK_ROUTE,
)
from src.Util.billing.redaction import sanitize_billing_sensitive_text

logger = logging.getLogger(__name__)


class APIAuditLogger:
    """
    Utility class for logging API requests and responses to the audit log.
    Designed to work as background tasks without blocking requests.
    """
    OAUTH_REDACTION_FIELD_FRAGMENTS = tuple(
        field
        for field in OAUTH_REDACTION_FIELD_NAMES
        if field not in {"code", "state", "nonce"}
    )
    PATREON_REDACTION_FIELD_FRAGMENTS = tuple(PATREON_REDACTION_FIELD_NAMES)
    BILLING_REDACTION_FIELD_FRAGMENTS = tuple(BILLING_REDACTION_FIELD_NAMES)
    SENSITIVE_TEXT_FIELD_NAMES = tuple(
        dict.fromkeys((*OAUTH_REDACTION_FIELD_NAMES, *PATREON_REDACTION_FIELD_NAMES, *BILLING_REDACTION_FIELD_NAMES))
    )
    
    # Sensitive fields to filter from request/response bodies
    SENSITIVE_FIELDS = [
        'password', 'password_hash', 'api_key', 'secret', 'token',
        'access_token', 'refresh_token', 'session_token', 'authorization',
        'current_password', 'new_password', 'password_candidate',
        'temporary_password', 'reset_token', 'reset_url', 'full_reset_url',
        'api_secret',
        'email', 'recipient', 'recipient_email', 'email_address',
        'subject', 'html', 'text', 'body', 'template_variables',
        'render_payload', 'provider_response', 'provider_payload',
        'webhook_payload', 'idempotency_key', 'activation_link',
        'reset_link', 'lookup_id', *OAUTH_REDACTION_FIELD_NAMES,
        *PATREON_REDACTION_FIELD_NAMES,
        *BILLING_REDACTION_FIELD_NAMES,
    ]

    SENSITIVE_FIELD_EXACT = {
        'email', 'recipient', 'subject', 'html', 'text', 'body', 'variables',
        'subject_template', 'text_template', 'html_template', 'referer', 'referrer',
        'lookup_id', 'secret', 'token', 'idempotency_key',
        'current_password', 'new_password', *OAUTH_REDACTION_FIELD_NAMES,
        *PATREON_REDACTION_FIELD_NAMES,
        *BILLING_REDACTION_FIELD_NAMES,
    }

    SENSITIVE_FIELD_FRAGMENTS = {
        'password', 'password_hash', 'api_key', 'access_token',
        'refresh_token', 'session_token', 'authorization',
        'temporary_password', 'reset_token', 'api_secret',
        'email', 'recipient_email', 'email_address', 'template_variables',
        'render_payload', 'provider_response', 'provider_payload',
        'webhook_payload', 'activation_link', 'reset_link',
        'reset_url', 'idempotency_key', *OAUTH_REDACTION_FIELD_FRAGMENTS,
        *PATREON_REDACTION_FIELD_FRAGMENTS,
        *BILLING_REDACTION_FIELD_FRAGMENTS,
    }
    
    # Sensitive headers to filter
    SENSITIVE_HEADERS = [
        'authorization', 'cookie', 'set-cookie', 'location', 'x-api-key', 'x-auth-token',
        'x-session-token', 'x-api-secret', 'idempotency-key',
        'svix-id', 'svix-signature', 'svix-timestamp',
        'webhook-signature', 'x-webhook-signature', 'x-resend-signature',
        'x-provider-init-token', 'x-oauth-state', 'x-oauth-link-token',
        *PATREON_REDACTION_HEADER_NAMES,
        *BILLING_REDACTION_HEADER_NAMES,
    ]

    RAW_BODY_AUDIT_EXCLUDED_PATHS = [
        '/webhooks/email',
        PATREON_WEBHOOK_ROUTE,
        STRIPE_WEBHOOK_ROUTE,
    ]
    
    # Endpoints to exclude from audit logging (high-frequency, low-value)
    EXCLUDED_PATHS = [
        '/ping',
        '/system/ping',  # Docker HEALTHCHECK every 30 s and the dashboard landing's status poll
        '/health',
        '/metrics',
        '/docs',
        '/redoc',
        '/openapi.json',
        '/documentation',  # rendered usage wiki, its search index and raw Markdown
        '/auth/validate',  # Phase 1.3: high-frequency, low-value validation — skip sync audit log
        '/webhooks/email',  # Provider webhooks verify raw bodies; never store raw payloads in API audit
    ]

    REDACTED_VALUE = '***FILTERED***'

    # Methods that change state. Admin reads are still audited; they are just not security events,
    # so an operator browsing the dashboard does not bury the real signals.
    WRITE_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})
    
    @staticmethod
    def should_log_request(path: str, method: str) -> bool:
        """
        Determine if a request should be logged based on path and method.
        
        Args:
            path: Request path
            method: HTTP method
            
        Returns:
            True if should log, False otherwise
        """
        # Exclude OPTIONS requests (CORS preflight - not business logic)
        if method == "OPTIONS":
            return False
        
        # Normalize path by removing query string if present
        path_without_query = path.split('?')[0]
        
        # Check if path is in exclusion list
        for excluded in APIAuditLogger.EXCLUDED_PATHS:
            # Exact match
            if path_without_query == excluded:
                return False
            # Sub-path match (e.g., /docs/openapi.json matches /docs)
            # Only match if followed by / to avoid false matches like /documents matching /docs
            if path_without_query.startswith(excluded + '/'):
                return False
        
        return True

    @staticmethod
    def _is_sensitive_field(key: str) -> bool:
        normalized = key.lower().replace('-', '_')
        if normalized in APIAuditLogger.SENSITIVE_FIELD_EXACT:
            return True
        return any(fragment in normalized for fragment in APIAuditLogger.SENSITIVE_FIELD_FRAGMENTS)


    @staticmethod
    def is_oauth_path(path: str) -> bool:
        """Return True for any OAuth login route: ``/auth/oauth/*``."""

        normalized_path = (path or "").split("?", 1)[0]
        return (
            normalized_path == "/auth/oauth"
            or normalized_path.startswith("/auth/oauth/")
        )

    @staticmethod
    def _normalized_path(path: str) -> str:
        return (path or "").split("?", 1)[0]

    @staticmethod
    def is_patreon_webhook_path(path: str) -> bool:
        """Return True for the Patreon webhook route family."""

        normalized_path = APIAuditLogger._normalized_path(path)
        return normalized_path == PATREON_WEBHOOK_ROUTE or normalized_path.startswith(PATREON_WEBHOOK_ROUTE + "/")

    @staticmethod
    def is_patreon_auth_path(path: str) -> bool:
        """Return True for Patreon account-link routes; never login routes."""

        normalized_path = APIAuditLogger._normalized_path(path)
        return normalized_path == "/auth/patreon" or normalized_path.startswith("/auth/patreon/")

    @staticmethod
    def is_patreon_internal_entitlement_path(path: str) -> bool:
        """Return True for dedicated internal Patreon entitlement S2S routes."""

        normalized_path = APIAuditLogger._normalized_path(path)
        if not normalized_path.startswith(PATREON_INTERNAL_ENTITLEMENTS_ROUTE_PREFIX):
            return False
        parts = [part for part in normalized_path.strip("/").split("/") if part]
        return len(parts) >= 4 and parts[0] == "internal" and parts[1] == "users" and parts[3] == "entitlements"

    @staticmethod
    def is_stripe_webhook_path(path: str) -> bool:
        """Return True for the Stripe webhook route family."""

        normalized_path = APIAuditLogger._normalized_path(path)
        return normalized_path == STRIPE_WEBHOOK_ROUTE or normalized_path.startswith(STRIPE_WEBHOOK_ROUTE + "/")

    @staticmethod
    def is_billing_internal_path(path: str) -> bool:
        """Return True for dedicated internal billing S2S route paths.

        Covers both the user-scoped family (`/internal/users/{user_hash}/billing*`) and the
        project-scoped catalog read (`/internal/projects/{project_hash}/billing/catalog`).
        """

        normalized_path = APIAuditLogger._normalized_path(path)
        parts = [part for part in normalized_path.strip("/").split("/") if part]
        if normalized_path.startswith(BILLING_INTERNAL_ROUTE_PREFIX):
            return len(parts) >= 4 and parts[0] == "internal" and parts[1] == "users" and parts[3] == "billing"
        if normalized_path.startswith(BILLING_INTERNAL_PROJECT_ROUTE_PREFIX):
            return len(parts) >= 4 and parts[0] == "internal" and parts[1] == "projects" and parts[3] == "billing"
        return False

    @staticmethod
    def is_billing_path(path: str) -> bool:
        """Return True for billing-owned webhook or internal S2S route families."""

        return APIAuditLogger.is_stripe_webhook_path(path) or APIAuditLogger.is_billing_internal_path(path)

    @staticmethod
    def is_patreon_path(path: str) -> bool:
        """Return True for Patreon-owned link, webhook, or S2S route families."""

        return (
            APIAuditLogger.is_patreon_auth_path(path)
            or APIAuditLogger.is_patreon_webhook_path(path)
            or APIAuditLogger.is_patreon_internal_entitlement_path(path)
        )

    @staticmethod
    def is_raw_body_audit_excluded(path: str) -> bool:
        """Return True when audit metadata is allowed but raw body capture is not."""

        normalized_path = APIAuditLogger._normalized_path(path)
        for excluded in APIAuditLogger.RAW_BODY_AUDIT_EXCLUDED_PATHS:
            if normalized_path == excluded or normalized_path.startswith(excluded + "/"):
                return True
        return False

    @staticmethod
    def raw_body_audit_exclusion_note(path: str) -> Optional[Dict[str, Any]]:
        """Return a safe placeholder for routes whose raw body must not be audited.

        Webhook routes still need exact bytes inside the route handler for HMAC
        verification.  API audit capture must therefore store only this neutral
        placeholder, never the provider payload, signature, or digest material.
        """

        if not APIAuditLogger.is_raw_body_audit_excluded(path):
            return None
        return {"_note": "Request body excluded from audit"}

    @staticmethod
    def infer_auth_method_for_path(path: str) -> Optional[str]:
        """Infer audit auth-method tags without widening the DB enum."""

        if APIAuditLogger.is_oauth_path(path):
            return "oauth"
        if APIAuditLogger.is_patreon_webhook_path(path):
            return "webhook"
        if APIAuditLogger.is_patreon_internal_entitlement_path(path):
            return "api_key"
        if APIAuditLogger.is_stripe_webhook_path(path):
            return "webhook"
        if APIAuditLogger.is_billing_internal_path(path):
            return "api_key"
        return None

    @staticmethod
    def sanitize_sensitive_text(value: str) -> str:
        """Redact email/link/token-like material from free-text audit values."""
        if not isinstance(value, str) or not value:
            return value

        sanitized = re.sub(
            r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b',
            APIAuditLogger.REDACTED_VALUE,
            value,
            flags=re.IGNORECASE,
        )
        sanitized = re.sub(r'https?://\S+', APIAuditLogger.REDACTED_VALUE, sanitized, flags=re.IGNORECASE)
        sanitized = re.sub(
            r'\b[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b',
            APIAuditLogger.REDACTED_VALUE,
            sanitized,
        )
        sanitized = re.sub(
            r'\b(api[_-]?key|token|secret|idempotency[_-]?key)\s*[=:]\s*\S+',
            lambda m: f"{m.group(1)}=[REDACTED]",
            sanitized,
            flags=re.IGNORECASE,
        )
        oauth_field_pattern = "|".join(re.escape(field) for field in APIAuditLogger.SENSITIVE_TEXT_FIELD_NAMES)
        sanitized = re.sub(
            rf'\b({oauth_field_pattern})\b\s*[=:]\s*([^\s,;&]+)',
            lambda m: f"{m.group(1)}=[REDACTED]",
            sanitized,
            flags=re.IGNORECASE,
        )
        return sanitize_billing_sensitive_text(sanitized)
    
    @staticmethod
    def filter_sensitive_data(data: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """
        Recursively filter sensitive data from dictionaries.
        
        Args:
            data: Data dictionary to filter
            
        Returns:
            Filtered dictionary with sensitive values masked
        """
        if not data or not isinstance(data, dict):
            return data
        
        filtered = {}
        for key, value in data.items():
            # Check if key is sensitive
            if APIAuditLogger._is_sensitive_field(key):
                filtered[key] = APIAuditLogger.REDACTED_VALUE
            elif isinstance(value, dict):
                # Recursively filter nested dictionaries
                filtered[key] = APIAuditLogger.filter_sensitive_data(value)
            elif isinstance(value, list):
                # Filter lists of dictionaries
                filtered[key] = [
                    APIAuditLogger.filter_sensitive_data(item) if isinstance(item, dict)
                    else APIAuditLogger.sanitize_sensitive_text(item) if isinstance(item, str)
                    else item
                    for item in value
                ]
            elif isinstance(value, str):
                filtered[key] = APIAuditLogger.sanitize_sensitive_text(value)
            else:
                filtered[key] = value
        
        return filtered
    
    @staticmethod
    def filter_headers(headers: Dict[str, str]) -> Dict[str, str]:
        """
        Filter sensitive headers.
        
        Args:
            headers: Request/response headers
            
        Returns:
            Filtered headers dictionary
        """
        filtered = {}
        for key, value in headers.items():
            if key.lower() in {"referer", "referrer"}:
                continue
            if key.lower() in APIAuditLogger.SENSITIVE_HEADERS:
                filtered[key] = APIAuditLogger.REDACTED_VALUE
            elif key.lower() in {"accept", "content-length", "content-type", "retry-after", "cache-control", "x-patreon-event"}:
                filtered[key] = APIAuditLogger.sanitize_sensitive_text(value)
        return filtered
    
    @staticmethod
    def extract_resource_info(path: str, method: str) -> tuple:
        """
        Extract resource type and ID from request path.
        
        Args:
            path: Request path
            method: HTTP method
            
        Returns:
            Tuple of (resource_type, resource_id)
        """
        parts = [p for p in path.strip('/').split('/') if p]

        if 'emails' in parts:
            idx = parts.index('emails')
            if len(parts) > idx + 1 and parts[idx + 1] not in {'resend', 'primary'}:
                return ('email', parts[idx + 1])
            return ('email', None)
        
        # Common patterns: /api/v1/users/{hash}, /api/v1/projects/{hash}
        resource_keywords = {
            'users': 'user',
            'projects': 'project',
            'groups': 'group',
            'user-groups': 'user_group',
            'project-groups': 'project_group',
            'roles': 'role',
            'permissions': 'permission',
            'sessions': 'session'
        }
        
        for keyword, resource_type in resource_keywords.items():
            if keyword in parts:
                idx = parts.index(keyword)
                # Next part might be the ID/hash
                if len(parts) > idx + 1:
                    potential_id = parts[idx + 1]
                    # Check if it looks like an ID (not another keyword)
                    if potential_id not in resource_keywords and '-' in potential_id:
                        return (resource_type, potential_id)
                return (resource_type, None)
        
        return (None, None)
    
    @staticmethod
    def is_security_event(path: str, method: str, status_code: int, user_type: Optional[str] = None) -> bool:
        """
        Determine if request is a security-relevant event.
        
        Args:
            path: Request path
            method: HTTP method
            status_code: Response status code
            user_type: User type if authenticated
            
        Returns:
            True if this is a security event
        """
        method_upper = (method or "").upper()
        if APIAuditLogger.is_patreon_webhook_path(path) and status_code >= 400:
            return True

        if APIAuditLogger.is_patreon_internal_entitlement_path(path) and status_code >= 400:
            return True

        if APIAuditLogger.is_patreon_auth_path(path) and (status_code >= 400 or method_upper in {"POST", "DELETE"}):
            return True

        if APIAuditLogger.is_stripe_webhook_path(path) and status_code >= 400:
            return True

        if APIAuditLogger.is_billing_internal_path(path) and status_code >= 400:
            return True

        # Failed authentication
        if APIAuditLogger.is_oauth_path(path) and status_code >= 400:
            return True

        # Failed authentication
        if status_code == 401 and '/auth/' in path:
            return True
        
        # Unauthorized access attempts
        if status_code == 403:
            return True
        
        is_write = method_upper in APIAuditLogger.WRITE_METHODS

        # Admin actions
        if is_write and '/admin/' in path and user_type in ['root', 'admin']:
            return True
        
        # DELETE operations
        if method_upper == 'DELETE':
            return True
        
        # User type or permission changes
        if is_write and any(keyword in path for keyword in ['/user-type', '/permissions', '/roles']):
            return True
        
        # Authenticated password change and password-reset links
        if '/password' in path or '/reset' in path:
            return True

        # Email activation/delivery lifecycle, including webhook-originated events
        if any(marker in path for marker in ['/auth/email', '/users/me/emails', '/webhooks/email']):
            return True
        
        return False
    
    @staticmethod
    def generate_tags(path: str, method: str, status_code: int, user_type: Optional[str] = None) -> List[str]:
        """
        Generate searchable tags for the audit log entry.
        
        Args:
            path: Request path
            method: HTTP method
            status_code: Response status code
            user_type: User type if authenticated
            
        Returns:
            List of tags
        """
        tags = []
        method_upper = (method or "").upper()
        
        # Add method tag
        tags.append((method or "").lower())
        
        # Add status category
        if status_code >= 500:
            tags.append('server_error')
        elif status_code >= 400:
            tags.append('client_error')
        elif status_code >= 300:
            tags.append('redirect')
        elif status_code >= 200:
            tags.append('success')
        
        # Add user type tag
        if user_type:
            tags.append(f'user_type_{user_type}')
        else:
            tags.append('unauthenticated')
        
        # Add endpoint category tags
        if '/auth/' in path:
            tags.append('authentication')
        if APIAuditLogger.is_oauth_path(path):
            tags.append('oauth')
            tags.append('external_idp')
        if APIAuditLogger.is_patreon_path(path):
            tags.append('patreon')
            tags.append('external_entitlement')
        if APIAuditLogger.is_patreon_webhook_path(path):
            tags.append('patreon_webhook')
            tags.append('webhook')
        if APIAuditLogger.is_patreon_internal_entitlement_path(path):
            tags.append('internal')
            tags.append('s2s')
            tags.append('patreon_entitlement')
        if APIAuditLogger.is_patreon_auth_path(path):
            tags.append('patreon_link')
        if APIAuditLogger.is_billing_path(path):
            tags.append('billing')
        if APIAuditLogger.is_stripe_webhook_path(path):
            tags.append('stripe')
            tags.append('stripe_webhook')
            tags.append('webhook')
        if APIAuditLogger.is_billing_internal_path(path):
            tags.append('internal')
            tags.append('s2s')
            tags.append('api_key')
            tags.append('billing_s2s')
        if APIAuditLogger.is_session_auth_security_path(path):
            tags.append('password_change')
            tags.append('session_auth')
        elif '/auth/email' in path or '/auth/password' in path:
            tags.append('email_link')
        if '/admin/' in path:
            tags.append('admin_action')
        if '/users/' in path:
            tags.append('user_management')
        if '/users/me/emails' in path:
            tags.append('email_identity')
        if '/webhooks/email' in path:
            tags.append('email_delivery')
            tags.append('webhook')
        if '/projects/' in path:
            tags.append('project_management')
        if '/groups/' in path:
            tags.append('group_management')
        if '/roles/' in path:
            tags.append('role_management')
        if '/permissions/' in path:
            tags.append('permission_management')
        
        # Add operation type
        if method_upper == 'POST':
            tags.append('create')
        elif method_upper == 'PUT' or method_upper == 'PATCH':
            tags.append('update')
        elif method_upper == 'DELETE':
            tags.append('delete')
        elif method_upper == 'GET':
            tags.append('read')

        if APIAuditLogger.is_security_event(path, method, status_code, user_type) and 'security_event' not in tags:
            tags.append('security_event')
        
        deduped_tags = []
        seen = set()
        for tag in tags:
            if tag not in seen:
                deduped_tags.append(tag)
                seen.add(tag)
        return deduped_tags

    @staticmethod
    def is_session_auth_security_path(path: str) -> bool:
        """Return True for security endpoints that require an existing session."""

        normalized_path = (path or "").split("?", 1)[0]
        return normalized_path == "/auth/password/change"
    
    @staticmethod
    def log_request(
        audit_id: str,
        request_id: str,
        http_method: str,
        endpoint_path: str,
        route_pattern: Optional[str],
        user_id: Optional[str],
        user_type: Optional[str],
        session_id: Optional[str],
        request_headers: Optional[Dict],
        request_body: Optional[Dict],
        request_query: Optional[Dict],
        request_size_bytes: int,
        client_ip: Optional[str],
        user_agent: Optional[str],
        referer: Optional[str],
        project_id: Optional[str],
        metadata: Optional[Dict],
        auth_method: str = "session",
        endpoint_digest: bytes | None = None,
    ) -> bool:
        """
        Log API request start to database (called in background).

        Args:
            All request details
            auth_method: Authentication method used ('session' or 'api_key').
                         Defaults to 'session' for authenticated session events.

        Returns:
            True if logged successfully, False otherwise
        """
        t0 = time.monotonic()
        try:
            logger.info(f"API Audit: Logging request [{http_method}] {endpoint_path} [audit_id={audit_id}]")

            # Filter sensitive data
            filtered_headers = APIAuditLogger.filter_headers(request_headers) if request_headers else None
            filtered_body = APIAuditLogger.filter_sensitive_data(request_body) if request_body else None
            filtered_query = None  # Query strings may contain bearer links.
            filtered_metadata = APIAuditLogger.filter_sensitive_data(metadata) if metadata else None
            # Readers of api_audit_log must never see token material
            session_id = audit_session_id(session_id)

            with get_connection() as conn:
                cursor = conn.cursor()
                logger.debug(f"Calling sp_log_api_request with method={http_method}, path={endpoint_path}")
                cursor.callproc('sp_log_api_request', (
                    audit_id,
                    request_id,
                    http_method,
                    endpoint_path,
                    route_pattern,
                    user_id,
                    user_type,
                    session_id,
                    json.dumps(filtered_headers) if filtered_headers else None,
                    json.dumps(filtered_body) if filtered_body else None,
                    json.dumps(filtered_query) if filtered_query else None,
                    request_size_bytes,
                    client_ip,
                    user_agent,
                    None,  # No raw Referer column, even for callers outside the middleware.
                    project_id,
                    json.dumps(filtered_metadata) if filtered_metadata else None,
                    auth_method,
                    endpoint_digest,
                ))
                conn.commit()

            logger.debug(f"Successfully logged API request: {audit_id}")
            log_auth_timing(logger, "api_audit_log", time.monotonic() - t0)
            return True

        except Exception as e:
            logger.error(
                f"Failed to log API request [audit_id={audit_id}, endpoint={endpoint_path}]: {e}",
                exc_info=True,
                extra={
                    "audit_id": audit_id,
                    "endpoint": endpoint_path,
                    "method": http_method,
                    "error_type": type(e).__name__
                }
            )
            return False
    
    @staticmethod
    def log_response(
        audit_id: str,
        response_status: int,
        response_body: Optional[Dict],
        response_headers: Optional[Dict],
        response_size_bytes: int,
        error_code: Optional[str],
        error_message: Optional[str],
        target_resource_type: Optional[str],
        target_resource_id: Optional[str],
        tags: Optional[List[str]],
        security_event: bool,
        *,
        request_body: Optional[Any] = None,
        request_size_bytes: Optional[int] = None,
        request_metadata: Optional[Dict] = None,
        affected_project_id: Optional[str] = None,
        api_key_actor: Optional[Dict] = None,
        duration_ms: Optional[int] = None,
    ) -> bool:
        """
        Update audit log with response details (called in background).

        Args:
            All response details
            duration_ms: Time the middleware measured for the request. The stored
                timestamps are whole seconds, so the database cannot derive it.

        Returns:
            True if logged successfully, False otherwise
        """
        try:
            logger.debug(f"Logging API response: status={response_status} [audit_id={audit_id}]")
            
            # Filter sensitive data
            filtered_body = APIAuditLogger.filter_sensitive_data(response_body) if response_body else None
            filtered_headers = APIAuditLogger.filter_headers(response_headers) if response_headers else None
            filtered_error_message = APIAuditLogger.sanitize_sensitive_text(error_message) if error_message else None
            
            with get_connection() as conn:
                cursor = conn.cursor()
                if request_size_bytes is not None:
                    # Complete capture in this same transaction, preserving the
                    # initial request_timestamp used by sp_update_api_response.
                    filtered_request = APIAuditLogger.filter_sensitive_data(request_body) if request_body is not None else None
                    filtered_metadata = APIAuditLogger.filter_sensitive_data(request_metadata) if request_metadata else {}
                    cursor.execute(
                        "UPDATE api_audit_log SET request_body = %s, request_size_bytes = %s, "
                        "metadata = JSON_MERGE_PATCH(COALESCE(metadata, JSON_OBJECT()), %s) WHERE id = %s",
                        (json.dumps(filtered_request) if filtered_request is not None else None,
                         request_size_bytes, json.dumps(filtered_metadata), audit_id),
                    )
                if api_key_actor is not None:
                    cursor.execute(
                        "UPDATE api_audit_log SET user_id=%s, user_type=%s, session_id=%s, project_id=%s WHERE id=%s",
                        (api_key_actor.get("user_id"), api_key_actor.get("user_type"), api_key_actor.get("key_id"),
                         api_key_actor.get("project_id"), audit_id),
                    )
                if affected_project_id is not None:
                    cursor.execute(
                        "UPDATE api_audit_log SET affected_project_id = %s WHERE id = %s",
                        (affected_project_id, audit_id),
                    )
                cursor.callproc('sp_update_api_response', (
                    audit_id,
                    response_status,
                    json.dumps(filtered_body) if filtered_body else None,
                    json.dumps(filtered_headers) if filtered_headers else None,
                    response_size_bytes,
                    error_code,
                    filtered_error_message,
                    target_resource_type,
                    target_resource_id,
                    json.dumps(tags) if tags else None,
                    security_event
                ))
                if duration_ms is not None:
                    # After the call: a database that still has the previous procedure
                    # writes a whole-second duration there, and this replaces it.
                    cursor.execute(
                        "UPDATE api_audit_log SET duration_ms = %s WHERE id = %s",
                        (max(0, int(duration_ms)), audit_id),
                    )
                conn.commit()

            logger.debug(f"Successfully logged API response: {audit_id}")
            return True
            
        except Exception as e:
            logger.error(
                f"Failed to log API response [audit_id={audit_id}, status={response_status}]: {e}", 
                exc_info=True,
                extra={
                    "audit_id": audit_id,
                    "status": response_status,
                    "error_type": type(e).__name__
                }
            )
            return False


def generate_audit_id() -> str:
    """Generate unique audit log ID"""
    return f"audit-{uuid.uuid4()}"


def generate_request_id() -> str:
    """Generate unique request ID"""
    return f"req-{uuid.uuid4()}"
