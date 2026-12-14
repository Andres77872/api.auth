"""Every route that sets a password calls the shared password policy.

Source scan of the five password-setting handlers. The admin reset route is
not listed: it only queues a link, and the policy runs when that link is
consumed by /auth/password/reset. The policy itself is unit-tested in
tests/unit/test_password_security.py.
"""

from __future__ import annotations

from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]


def _source(path: str) -> str:
    return (ROOT / path).read_text()


def _function_block(source: str, start_marker: str, end_markers: tuple[str, ...]) -> str:
    start = source.index(start_marker)
    end_positions = [source.find(marker, start + len(start_marker)) for marker in end_markers]
    end_positions = [pos for pos in end_positions if pos != -1]
    end = min(end_positions) if end_positions else len(source)
    return source[start:end]


@pytest.mark.parametrize(
    ("surface", "path", "start_marker", "end_markers"),
    [
        ("registration", "src/routes/auth.py", "async def register(", ("@router.post",)),
        ("public_reset_consume", "src/routes/auth.py", "async def reset_password_with_link(", ("# ---------------------------------------------------------------------------", "@router.post")),
        ("authenticated_change_password", "src/routes/auth.py", "password/change", ("@router.post", "# ---------------------------------------------------------------------------")),
        ("root_creation", "src/routes/user_types_auth.py", "async def create_root_user_endpoint(", ("@router.post",)),
        ("admin_creation", "src/routes/user_types_auth.py", "async def create_admin_user_endpoint(", ("@router.",)),
    ],
)
def test_all_password_setting_surfaces_call_shared_password_policy(surface, path, start_marker, end_markers):
    source = _source(path)
    assert start_marker in source, f"{surface} marker missing in {path}"
    block = _function_block(source, start_marker, end_markers)

    assert "assert_password_policy(" in block or "validate_password_policy(" in block
