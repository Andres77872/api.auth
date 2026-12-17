"""
Middleware Package

Contains all middleware components for the application.
"""

from src.middleware.api_audit import APIAuditMiddleware
from src.middleware.auth_context import AuthContextMiddleware
from src.middleware.authentication import (
    verify_session,
    verify_admin_access,
    security
)
from src.middleware.error_handler import register_exception_handlers
from src.middleware.request_validation import RequestValidationMiddleware

__all__ = [
    # Middleware classes
    'APIAuditMiddleware',
    'AuthContextMiddleware',
    'RequestValidationMiddleware',
    
    # Authentication dependencies
    'verify_session',
    'verify_admin_access',
    'security',
    
    # Error handler registration
    'register_exception_handlers',
]
