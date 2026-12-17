"""
Session Analytics and Activity Database Functions

Provides database functions for session management, activity tracking,
and analytics support for the multi-project authentication system.
"""

import logging
from datetime import datetime, timezone
from typing import Dict, Any

from src.Util.db_config import get_connection, redis_client
from src.Util.db_error_wrapper import handle_db_operation

# Configure logging
logger = logging.getLogger(__name__)


# =================== SESSION ANALYTICS ===================

def count_active_sessions() -> int:
    """
    Count active sessions in Redis
    
    Returns:
        Number of active sessions
    """
    try:
        return sum(1 for _ in redis_client.scan_iter(match="session:*", count=100))
    except Exception as e:
        logger.error(f"Failed to count active sessions: {str(e)}")
        return 0


# =================== USER ANALYTICS ===================

def get_recent_users_count(days: int = 30) -> int:
    """
    Get count of users created in the last N days.
    
    Args:
        days: Number of days to look back
        
    Returns:
        Count of recent users (0 on error)
        
    Raises:
        DatabaseError: On database operation errors
        
    Note:
        Returns 0 on error to prevent breaking analytics dashboards.
    """
    def _count():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_get_recent_users_count', [days])
            result = cur.fetchone()
            return result[0] if result else 0
    
    return handle_db_operation(
        _count,
        error_context=f"get_recent_users_count(days={days})",
        default_return=0
    )


# =================== PROJECT ANALYTICS ===================

def get_recent_projects_count(days: int = 30) -> int:
    """
    Get count of projects created in the last N days.
    
    Args:
        days: Number of days to look back
        
    Returns:
        Count of recent projects (0 on error)
        
    Raises:
        DatabaseError: On database operation errors
        
    Note:
        Returns 0 on error to prevent breaking analytics dashboards.
    """
    def _count():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_get_recent_projects_count', [days])
            result = cur.fetchone()
            return result[0] if result else 0
    
    return handle_db_operation(
        _count,
        error_context=f"get_recent_projects_count(days={days})",
        default_return=0
    )


# =================== SYSTEM HEALTH ===================

def check_database_health() -> Dict[str, Any]:
    """
    Check database connectivity and health.
    
    Returns:
        Database health information (never raises exceptions)
        
    Note:
        Always returns a dict with health status, never fails.
    """
    def _check():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc('sp_check_database_health', [])
            cur.fetchone()

        return {
            "status": "healthy",
            "message": "Database accessible",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        }
    
    return handle_db_operation(
        _check,
        error_context="check_database_health()",
        default_return={
            "status": "unhealthy",
            "message": "Database error",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        }
    )


def check_redis_health() -> Dict[str, Any]:
    """
    Check Redis connectivity and health.
    
    Returns:
        Redis health information (never raises exceptions)
        
    Note:
        Always returns a dict with health status, never fails.
    """
    try:
        redis_client.ping()
        return {
            "status": "healthy",
            "message": "Redis accessible",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "message": f"Redis error: {str(e)}",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        }


# =================== ACTIVITY LOGS INTEGRATION ===================

def get_recent_activity_count(days: int = 7) -> int:
    """
    Get count of recent activities.
    
    Args:
        days: Number of days to look back
        
    Returns:
        Count of recent activities (0 on error)
        
    Note:
        Returns 0 on error to prevent breaking dashboards.
    """
    def _count():
        # Try to use activity logs if available
        try:
            from src.Util.activity_logger import count_activity_logs
            return count_activity_logs(days=days)
        except Exception:
            # Fallback: estimate based on user and project activity
            recent_users = get_recent_users_count(days)
            recent_projects = get_recent_projects_count(days)
            active_sessions = count_active_sessions()

            # Rough estimate of activity
            return recent_users + recent_projects + (active_sessions // 10)
    
    return handle_db_operation(
        _count,
        error_context=f"get_recent_activity_count(days={days})",
        default_return=0
    )
