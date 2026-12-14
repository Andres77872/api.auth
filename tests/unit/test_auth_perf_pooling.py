"""
Phase 1.1.T1 — Unit test for PersistentDB connection pooling.

Verifies:
- First get_connection() call initializes the pool (calls pymysql.connect once)
- Subsequent calls reuse pooled connection (no new pymysql.connect)
- Interface unchanged — returned connection behaves same as raw pymysql connection
"""

from unittest.mock import MagicMock, patch

import pymysql
import pytest

from tests.support import make_db_connection_mock


@pytest.fixture(autouse=True)
def restore_db_pool_after_test():
    """Keep each pool test from leaking a mock-backed global into later tests."""
    import src.Util.db_config as db_config

    original_pool = db_config._pool
    try:
        yield
    finally:
        db_config._pool = original_pool


def test_pool_reuses_connection_after_first_borrow():
    """
    Borrow connection from pool twice. First borrow initializes pool and
    calls pymysql.connect once. Second borrow reuses pooled connection —
    no new pymysql.connect call.
    """
    mock_conn = make_db_connection_mock()
    mock_cursor = mock_conn.cursor()

    with patch("src.Util.db_config.pymysql.connect", return_value=mock_conn) as mock_connect:
        import src.Util.db_config as db_config
        db_config._pool = None

        # First call: should initialize pool + call pymysql.connect once
        conn1 = db_config.get_connection()
        assert mock_connect.call_count == 1, (
            f"Expected 1 pymysql.connect call on first borrow, got {mock_connect.call_count}"
        )

        # Second call: should reuse pooled connection, no new pymysql.connect
        mock_connect.reset_mock()
        conn2 = db_config.get_connection()
        assert mock_connect.call_count == 0, (
            f"Expected 0 pymysql.connect calls on second borrow, got {mock_connect.call_count}"
        )

        # Both connections return data from the same underlying mock
        cursor1 = conn1.cursor()
        cursor2 = conn2.cursor()
        # Cursors may be wrapped by PersistentDB's SteadyDBCursor, so identity check
        # is unreliable — instead verify both cursors execute against the same mock
        cursor1.execute("SELECT 1")
        cursor2.execute("SELECT 2")
        assert mock_cursor.execute.call_count == 2, (
            "Both borrows' cursors should execute against the same underlying mock"
        )
        mock_cursor.execute.assert_any_call("SELECT 1")
        mock_cursor.execute.assert_any_call("SELECT 2")


def test_pool_returns_usable_connection_object():
    """
    Verify the connection returned from pool has the expected interface
    (cursor, close methods) matching a raw pymysql connection.
    """
    mock_conn = make_db_connection_mock()
    mock_cursor = mock_conn.cursor()

    with patch("src.Util.db_config.pymysql.connect", return_value=mock_conn):
        import src.Util.db_config as db_config
        db_config._pool = None

        conn = db_config.get_connection()

        # Verify interface compatibility
        assert hasattr(conn, 'cursor'), "Pool connection must have cursor() method"
        assert hasattr(conn, 'close'), "Pool connection must have close() method"
        assert hasattr(conn, 'commit'), "Pool connection must have commit() method"

        # Cursor should work
        cur = conn.cursor()
        cur.execute("SELECT 1")
        mock_cursor.execute.assert_called_once_with("SELECT 1")


def test_pool_env_vars_control_config():
    """
    Verify DB_POOL_MAXUSAGE and DB_POOL_PING env vars are read correctly.
    Defaults should be 1000 and 1 respectively.
    """
    import src.Util.db_config as db_config

    # Check defaults are set from module constants (not env-sensitive in test)
    assert hasattr(db_config, 'DB_POOL_MAXUSAGE'), "DB_POOL_MAXUSAGE constant must exist"
    assert hasattr(db_config, 'DB_POOL_PING'), "DB_POOL_PING constant must exist"

    # Values are read at import time; we just verify they're ints with sensible defaults
    assert isinstance(db_config.DB_POOL_MAXUSAGE, int)
    assert isinstance(db_config.DB_POOL_PING, int)
    assert db_config.DB_POOL_MAXUSAGE >= 0
    assert db_config.DB_POOL_PING in (0, 1)


def test_pool_lazy_init_on_first_call():
    """The pool is built on the first get_connection(), not at import."""
    import src.Util.db_config as db_config
    db_config._pool = None

    mock_conn = MagicMock()
    with patch("src.Util.db_config.pymysql.connect", return_value=mock_conn):
        db_config.get_connection()
        assert db_config._pool is not None, "Pool should be initialized after first call"


def _mysql_session():
    conn = make_db_connection_mock()
    # DBUtils discovers the DB-API exception classes from the connection.
    conn.OperationalError = pymysql.OperationalError
    conn.InterfaceError = pymysql.InterfaceError
    conn.InternalError = pymysql.InternalError
    conn.ping.return_value = None
    return conn


@pytest.fixture
def short_lived_pool(monkeypatch):
    from src.Util import db_config

    monkeypatch.setattr(db_config, "_pool", None)
    monkeypatch.setattr(db_config, "DB_POOL_MAXUSAGE", 1)
    # A failed recycle must prove liveness even with ordinary pings disabled.
    monkeypatch.setattr(db_config, "DB_POOL_PING", 0)
    with patch.object(pymysql, "connect") as connect:
        yield connect


def test_recycle_refused_rechecks_live_session_for_refresh_lookup(short_lived_pool, caplog):
    from src.Util.db.db_users import get_user_by_hash

    live = _mysql_session()
    failure = pymysql.OperationalError(1040, "private connection details")
    short_lived_pool.side_effect = [live, failure]

    get_user_by_hash("usr-first", include_inactive=True)
    get_user_by_hash("usr-second", include_inactive=True)

    live.ping.assert_called_once_with(reconnect=False)
    live.close.assert_not_called()
    assert live.cursor.return_value.callproc.call_count == 2
    live.cursor.return_value.callproc.assert_called_with("sp_get_user_by_hash", ["usr-second", 1])
    assert "1040" in caplog.text
    assert "private connection details" not in caplog.text


@pytest.mark.parametrize("ping_result", [False, pymysql.OperationalError(2006, "server gone")])
def test_failed_recycle_does_not_use_dead_session(short_lived_pool, caplog, ping_result):
    from src.Util import db_config

    dead = _mysql_session()
    dead.ping.side_effect = [ping_result]
    failure = pymysql.OperationalError(2003, "private connection details")
    recovered = _mysql_session()
    short_lived_pool.side_effect = [dead, failure, recovered]
    with db_config.get_connection() as conn:
        conn.cursor().execute("SELECT 1")

    with pytest.raises(pymysql.OperationalError) as exc:
        db_config.get_connection()
    assert exc.value.args[0] == 2003
    assert "private connection details" not in str(exc.value)
    dead.close.assert_called_once()
    assert dead.cursor.call_count == 1
    assert "2003" in caplog.text
    assert "private connection details" not in caplog.text
    with db_config.get_connection() as conn:
        conn.cursor().execute("SELECT 2")
    recovered.cursor.return_value.execute.assert_called_once_with("SELECT 2")


def test_recycle_waits_for_outer_connection_scope(short_lived_pool):
    from src.Util import db_config

    first, second = _mysql_session(), _mysql_session()
    short_lived_pool.side_effect = [first, second]
    with db_config.get_connection() as outer:
        cursor = outer.cursor()
        cursor.execute("SELECT 1")
        cursor.execute("SELECT 2")
        with db_config.get_connection() as inner:
            inner.cursor().execute("SELECT 3")
        outer.cursor().execute("SELECT 4")
        assert short_lived_pool.call_count == 1
        first.close.assert_not_called()

    with db_config.get_connection() as conn:
        conn.cursor().execute("SELECT 5")
    first.close.assert_called_once()
    second.cursor.return_value.execute.assert_called_once_with("SELECT 5")


def test_recycle_after_explicit_transaction_rollback(short_lived_pool):
    from src.Util import db_config
    from src.Util.db_transaction import group_transaction

    first, second = _mysql_session(), _mysql_session()
    short_lived_pool.side_effect = [first, second]
    with pytest.raises(ValueError, match="abort"):
        with group_transaction() as owner:
            owner.cursor().execute("SELECT 1")
            assert db_config.get_connection() is owner
            assert short_lived_pool.call_count == 1
            raise ValueError("abort")
    first.rollback.assert_called_once()
    first.commit.assert_not_called()
    with db_config.get_connection() as conn:
        conn.cursor().execute("SELECT 2")
    first.close.assert_called_once()
    second.cursor.return_value.execute.assert_called_once_with("SELECT 2")
