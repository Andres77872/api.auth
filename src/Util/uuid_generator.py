"""
UUID Generator Utility

Centralized UUID generation for database entities to ensure consistent formatting
across the application.
"""

import uuid


def generate_user_id() -> str:
    """Generate a unique user ID with 'usr-' prefix."""
    return f"usr-{str(uuid.uuid4())}"


def generate_project_id() -> str:
    """Generate a unique project ID with 'proj-' prefix."""
    return f"proj-{str(uuid.uuid4())}"


def generate_user_group_id() -> str:
    """Generate a unique user group ID with 'ug-' prefix."""
    return f"ug-{str(uuid.uuid4())}"


def generate_project_group_id() -> str:
    """Generate a unique project group ID with 'projg-' prefix."""
    return f"projg-{str(uuid.uuid4())}"


def generate_project_group_member_id() -> str:
    """Generate a unique project group member ID."""
    return f"pgm-{str(uuid.uuid4()).replace('-', '')}"


def generate_user_group_member_id() -> str:
    """Generate a unique user group member ID."""
    return f"ugm-{str(uuid.uuid4()).replace('-', '')}"


def generate_user_group_project_id() -> str:
    """Generate a unique user group project ID."""
    return f"ugp-{str(uuid.uuid4()).replace('-', '')}"


def generate_activity_log_id() -> str:
    """Generate a unique activity log ID."""
    return f"act-{str(uuid.uuid4()).replace('-', '')}"


def generate_hash(prefix: str) -> str:
    """Generate a hash with custom prefix."""
    return f"{prefix.upper()}-{str(uuid.uuid4()).replace('-', '').upper()}"


def generate_user_hash() -> str:
    """Generate a unique user hash."""
    return generate_hash("usr")
