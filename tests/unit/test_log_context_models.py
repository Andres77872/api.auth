"""Unit tests for src/Util/log_context_models.py.

The models are plain field containers, so only the two rules they actually
carry are tested: the timezone-aware default timestamp and the one required
field.
"""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from src.Util.log_context_models import LogContext, OperationMetadata


def test_log_context_default_timestamp_is_timezone_aware_now():
    ctx = LogContext()
    # Subtracting from an aware "now" raises TypeError if the default is naive.
    assert (datetime.now(timezone.utc) - ctx.timestamp).total_seconds() < 1


def test_operation_metadata_requires_operation_name():
    with pytest.raises(ValidationError):
        OperationMetadata()
