"""
Request Validation and Processing Middleware

Handles request validation, processing time tracking, and activity logging context.
"""

import asyncio
import os
import time
import logging
from typing import Callable
from fastapi import Request, BackgroundTasks
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response, JSONResponse

from src.Util.error_handler import ValidationError, ErrorCode, build_error_response
from src.Util.activity_logger import set_request_context, clear_request_context
from src.Util.auth_constants import DEFAULT_ALLOWED_ORIGINS
from src.Util.logger_ws import logger
from src.mcp_auth import is_protocol_request
from src.middleware.body_limit import apply_reject_cors_headers

# Configure logging
log = logging.getLogger(__name__)

# CORS allowlist — same ALLOWED_ORIGINS value and shared default as the CORS
# middleware in main.py, so early reject branches never emit an invalid wildcard
# under the credentialed CORS policy (allow_credentials=True).
_allowed_origins_env = os.environ.get("ALLOWED_ORIGINS", DEFAULT_ALLOWED_ORIGINS)
ALLOWED_ORIGINS = [o.strip() for o in _allowed_origins_env.split(",") if o.strip()]


def _apply_cors_reject_headers(request: Request, response: Response) -> None:
    """Reflect a whitelisted Origin on early reject responses (never wildcard)."""
    apply_reject_cors_headers(request.scope, response, ALLOWED_ORIGINS)


async def _send_access_log(data: dict) -> None:
    """Keep access-log delivery independent of the outcome of the application call.

    In-process ASGI clients await background tasks. A delivery failure must not
    turn a completed action into an apparent failure that callers might retry.
    """
    try:
        async with asyncio.timeout(2):
            await logger(data, 'auth', 'access')
    except Exception as exc:
        # Exceptions from HTTP clients can include credentials or request URLs.
        log.warning("Access log delivery failed (%s)", type(exc).__name__)


class RequestValidationMiddleware(BaseHTTPMiddleware):
    """
    Middleware for request validation, processing time tracking, and activity logging context.
    
    Features:
    - Validates user-agent header presence
    - Tracks request processing time
    - Sets activity logging context (IP, user agent)
    - Logs requests via logger_ws
    
    Usage:
        app = FastAPI()
        app.add_middleware(RequestValidationMiddleware)
    """
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Process and validate incoming requests.
        
        Args:
            request: Incoming HTTP request
            call_next: Next middleware/endpoint in chain
            
        Returns:
            Response from endpoint or validation error response
        """
        if is_protocol_request(request):
            # Protocol queries can contain state. Do not forward them to the HTTP access logger.
            return await call_next(request)
        start_time = time.time()
        
        # Validate user-agent header
        if 'user-agent' not in request.headers:
            response = JSONResponse(status_code=422, content=build_error_response(ValidationError("User-Agent header is required", ErrorCode.MISSING_REQUIRED_FIELD)))
            process_time = time.time() - start_time
            response.headers["X-Process-Time"] = str(process_time)
            _apply_cors_reject_headers(request, response)
            return response
        
        # Extract IP address for activity logging
        ip_address = self._get_client_ip(request)
        
        # Extract user agent for activity logging
        user_agent = request.headers.get('user-agent')
        
        # Set activity logging context
        set_request_context(ip_address=ip_address, user_agent=user_agent)
        
        try:
            # Process request
            response = await call_next(request)
            
            # Calculate process time
            process_time = time.time() - start_time
            response.headers["X-Process-Time"] = str(process_time)
            
            # Prepare logging data
            data = {
                'path': request.url.path,
                'host': request.url.hostname,
                'query': str(request.query_params),
                'method': request.method,
                'cl': request.headers.get('content-length'),
                'ua': user_agent,
                'status': response.status_code,
                'time': process_time,
                'ip': ip_address if ip_address else 'localhost'
            }
            
            # Log request in background
            background_task = BackgroundTasks()
            background_task.add_task(_send_access_log, data)
            
            # Merge with existing background tasks if any
            if hasattr(response, 'background'):
                if response.background:
                    # Add our task to existing background
                    response.background.add_task(_send_access_log, data)
                else:
                    response.background = background_task
            else:
                response.background = background_task
            
            return response
            
        finally:
            # Clean up activity logging context
            clear_request_context()
    
    def _get_client_ip(self, request: Request) -> str:
        """
        Extract client IP address from request.
        
        Args:
            request: HTTP request
            
        Returns:
            Client IP address
        """
        # Check for X-Forwarded-For header (proxy/load balancer)
        try:
            forwarded_for = request.headers.get('x-forwarded-for')
            if forwarded_for:
                return forwarded_for.split(',')[0].strip()
        except Exception:
            pass
        
        # Check for X-Real-IP header
        real_ip = request.headers.get('x-real-ip')
        if real_ip:
            return real_ip
        
        # Fall back to direct client
        if request.client:
            return request.client.host
        
        return 'localhost'
