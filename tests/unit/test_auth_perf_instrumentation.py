"""Routine timings are diagnostic. Slow and failed connections remain visible."""

import logging
import runpy
from unittest.mock import patch

import pytest

from src.Util import cache_manager, db_config
from src.Util.db import db_enhanced


def test_cache_import_does_not_configure_root_logging():
    with patch.object(logging, "basicConfig") as configure:
        runpy.run_path(cache_manager.__file__)
    configure.assert_not_called()


@pytest.mark.parametrize(("level", "seconds", "expected"), [
    (logging.INFO, 0.000581, []),
    (logging.INFO, 0.099999, []),
    (logging.DEBUG, 0.000581, [(logging.DEBUG, "AUTH_PERF|db_connection|0.581")]),
    (logging.INFO, 0.100, [(logging.WARNING, "AUTH_PERF|db_connection|100.000")]),
])
def test_db_connection_timing(caplog, level, seconds, expected):
    caplog.set_level(level)
    with patch.object(db_config, "_pool") as pool, patch.object(db_config, "time") as clock:
        clock.monotonic.side_effect = [0, seconds]
        assert db_config.get_connection() is pool.connection.return_value
    assert [(r.levelno, r.getMessage()) for r in caplog.records] == expected


def test_db_failure_is_logged_once_and_propagated(caplog):
    caplog.set_level(logging.INFO)
    failure = ConnectionError("private connection details")
    with patch.object(db_config, "_pool") as pool:
        pool.connection.side_effect = failure
        with pytest.raises(ConnectionError) as exc:
            db_config.get_connection()
    assert exc.value is failure
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert "ConnectionError" in caplog.text
    assert str(failure) not in caplog.text


def test_routine_session_validation_is_quiet_at_info(caplog):
    caplog.set_level(logging.INFO)
    with patch.object(db_enhanced, "validate_access_session") as validate, patch.object(db_enhanced, "time") as clock:
        clock.monotonic.side_effect = [0, 0.007299]
        assert db_enhanced.validate_session("a.b.c") is validate.return_value
    assert "AUTH_PERF" not in caplog.text
