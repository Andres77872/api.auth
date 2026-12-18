"""Unit tests for src/Util/db/db_audit_analytics.py.

Tests each DB wrapper function with mocked cursors, verifying callproc args
and result parsing. Multi-result-set handling is tested explicitly.
"""

from unittest.mock import MagicMock, patch
from datetime import datetime, timezone

import pytest
import pymysql

from src.Util.error_handler import DatabaseError
from src.Util.db.db_audit_analytics import (
    AUDIT_SEVERITY_SQL,
    count_security_events,
    get_activity_security_events,
    get_audit_logs,
    count_audit_logs,
    get_audit_statistics,
    get_security_events,
    get_user_api_activity_summary,
)


def _make_mock_cursor(fetchall_rows=None, fetchone_row=None, nextset_return=None):
    """Create a mock cursor with configurable fetch behavior."""
    cur = MagicMock()
    cur.fetchall.return_value = fetchall_rows or []
    cur.fetchone.return_value = fetchone_row
    cur.nextset.return_value = nextset_return
    return cur


def _make_mock_connection(cursor):
    """Create a mock connection context manager."""
    conn = MagicMock()
    conn.__enter__ = MagicMock(return_value=conn)
    conn.__exit__ = MagicMock(return_value=False)
    conn.cursor.return_value = cursor
    return conn


# ─── get_audit_logs ─────────────────────────────────────────────────────────

class TestGetAuditLogs:
    @pytest.mark.parametrize("projects", [frozenset(), frozenset({"assigned"})])
    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_missing_scoped_procedure_does_not_retry_globally(self, get_connection, projects):
        cur = _make_mock_cursor()
        cur.callproc.side_effect = pymysql.OperationalError(1305, "Missing scoped procedure")
        get_connection.return_value = _make_mock_connection(cur)
        with pytest.raises(DatabaseError):
            get_audit_logs(allowed_projects=projects)
        cur.callproc.assert_called_once()
        assert cur.callproc.call_args.args[0] == "sp_get_audit_logs_scoped"

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_calls_sp_with_correct_args(self, mock_get_conn):
        cur = _make_mock_cursor(fetchall_rows=[])
        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = get_audit_logs(limit=100, offset=10, days=7)

        cur.callproc.assert_called_once()
        call_args = cur.callproc.call_args[0]
        assert call_args[0] == "sp_get_audit_logs"
        params = call_args[1]
        assert params[0] == 100   # limit
        assert params[1] == 10    # offset
        assert params[9] == 7     # days
        assert result == []

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_parses_rows_to_dicts(self, mock_get_conn):
        row = (
            "audit-1", "req-1", "GET", "/admin/users", "/admin/users",
            "usr-1", "admin", "sess-1",
            None, None, 0,
            200, None, 1024,
            datetime(2026, 4, 16, tzinfo=timezone.utc),
            datetime(2026, 4, 16, tzinfo=timezone.utc), 45,
            "192.168.1.1", "Mozilla/5.0", None,
            True, None, None,
            "proj-1", None, None,
            None, ["get", "success"], False,
            "adminuser", "usr-hash-1",
            "Test Project", "prj-hash-1",
        )
        cur = _make_mock_cursor(fetchall_rows=[row])
        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = get_audit_logs()

        assert len(result) == 1
        assert result[0]["id"] == "audit-1"
        assert result[0]["http_method"] == "GET"
        assert result[0]["username"] == "adminuser"
        assert result[0]["project_name"] == "Test Project"
        assert result[0]["session_id"] == "sess-1"

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_masks_legacy_access_token_prefix_in_session_id(self, mock_get_conn):
        # Rows written before the fix stored the first 256 chars of the bearer JWT.
        from src.Util.JWT_Security import JWTTokenHandler

        token = JWTTokenHandler.create_access_token("sess-legacy", "usr-hash-1", "prj-hash-1")
        legacy_row = ("audit-legacy", "req-1", "GET", "/users/profile", None,
                      "usr-1", "consumer", token[:256]) + (None,) * 25
        cur = _make_mock_cursor(fetchall_rows=[legacy_row])
        mock_get_conn.return_value = _make_mock_connection(cur)

        result = get_audit_logs()

        stored = result[0]["session_id"]
        assert stored.startswith("tokhash:")
        assert token[:40] not in stored
        assert "." not in stored


# ─── count_audit_logs ───────────────────────────────────────────────────────

class TestCountAuditLogs:
    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_returns_count(self, mock_get_conn):
        cur = _make_mock_cursor(fetchone_row=(42,))
        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = count_audit_logs(days=7)

        cur.callproc.assert_called_once_with("sp_count_audit_logs", [
            None, None, None, None, None, None, None, 7, None,
        ])
        assert result == 42

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_returns_zero_on_no_row(self, mock_get_conn):
        cur = _make_mock_cursor(fetchone_row=None)
        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = count_audit_logs()
        assert result == 0


# ─── get_audit_statistics (multi-result-set) ────────────────────────────────

class TestGetAuditStatistics:
    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_handles_4_result_sets(self, mock_get_conn):
        cur = MagicMock()
        cur.fetchone.return_value = (15000, 14200, 800, 45.2, 2340, 1024, 4096)
        cur.fetchall.side_effect = [
            # Result set 2: by_method
            [("GET", 12000, 30.5), ("POST", 2500, 85.1)],
            # Result set 3: top_endpoints
            [("/auth/login", 5000, 120, 4800, 200)],
            # Result set 4: status_distribution
            [(200, 13000), (401, 500)],
        ]
        cur.nextset.return_value = True

        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = get_audit_statistics(days=7)

        assert "overview" in result
        assert result["overview"]["total_requests"] == 15000
        assert result["overview"]["success_rate"] == pytest.approx(94.67, rel=0.1)

        assert len(result["by_method"]) == 2
        assert result["by_method"][0]["http_method"] == "GET"

        assert len(result["top_endpoints"]) == 1
        assert result["top_endpoints"][0]["endpoint_path"] == "/auth/login"

        assert len(result["status_distribution"]) == 2
        assert result["status_distribution"][0]["response_status"] == 200

        # Verify nextset was called 3 times (between 4 result sets)
        assert cur.nextset.call_count == 3

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_returns_zeroed_on_empty(self, mock_get_conn):
        cur = MagicMock()
        cur.fetchone.return_value = None
        cur.fetchall.return_value = []
        cur.nextset.return_value = False

        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = get_audit_statistics()

        # When fetchone returns None, overview dict is empty (no exception raised)
        assert result["overview"] == {}
        assert result["by_method"] == []
        assert result["top_endpoints"] == []
        assert result["status_distribution"] == []


# ─── get_security_events ────────────────────────────────────────────────────

class TestGetSecurityEvents:
    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_filters_severity_and_scope_before_the_limit(self, mock_get_conn):
        cur = _make_mock_cursor(fetchall_rows=[("a1",) + (None,) * 15 + ("critical",)])
        mock_get_conn.return_value = _make_mock_connection(cur)

        events = get_security_events(limit=50, offset=5, days=1, severity="critical",
                                     allowed_projects=frozenset({"p2", "p1"}))

        sql, params = cur.execute.call_args.args
        assert "a.security_event = TRUE" in sql
        assert "a.affected_project_id IN (%s,%s)" in sql
        assert f"{AUDIT_SEVERITY_SQL} = %s" in sql.split(" WHERE ", 1)[1]
        assert sql.endswith("ORDER BY a.request_timestamp DESC, a.id LIMIT %s OFFSET %s")
        assert params == [1, "p1", "p2", "critical", 50, 5]
        assert events[0]["id"] == "a1" and events[0]["severity"] == "critical"

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_an_admin_without_projects_reads_nothing(self, mock_get_conn):
        assert get_security_events(allowed_projects=frozenset()) == []
        assert get_activity_security_events(allowed_projects=frozenset()) == []
        assert count_security_events(30, allowed_projects=frozenset()) == {"api_audit": {}, "activity_log": {}}
        mock_get_conn.assert_not_called()

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_activity_events_filter_severity_in_sql(self, mock_get_conn):
        cur = _make_mock_cursor(fetchall_rows=[])
        mock_get_conn.return_value = _make_mock_connection(cur)

        get_activity_security_events(p_hours=48, p_limit=10, severity="warning")

        sql, params = cur.execute.call_args.args
        assert "al.severity_level IN ('warning', 'critical')" in sql
        assert "al.severity_level = %s" in sql
        assert "affected_project_id" not in sql  # root reads every project
        assert sql.endswith("ORDER BY al.created_at DESC, al.id LIMIT %s")
        assert params == [48, "warning", 10]

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_counts_cover_every_matching_event_by_source_and_severity(self, mock_get_conn):
        cur = _make_mock_cursor()
        cur.fetchall.side_effect = [[("critical", 4), ("info", 9)], [("warning", 2)]]
        mock_get_conn.return_value = _make_mock_connection(cur)

        counts = count_security_events(7, allowed_projects=frozenset({"p1"}))

        assert counts == {"api_audit": {"critical": 4, "info": 9}, "activity_log": {"warning": 2}}
        (audit_sql, audit_params), (activity_sql, activity_params) = (c.args for c in cur.execute.call_args_list)
        assert "LIMIT" not in audit_sql and audit_sql.endswith("GROUP BY severity")
        assert audit_params == [7, "p1"]
        assert activity_params == [7 * 24, "p1"]

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_counts_skip_sources_left_out(self, mock_get_conn):
        cur = _make_mock_cursor()
        cur.fetchall.side_effect = [[("warning", 3)]]
        mock_get_conn.return_value = _make_mock_connection(cur)

        counts = count_security_events(1, sources=["activity_log"])

        assert counts == {"api_audit": {}, "activity_log": {"warning": 3}}
        assert cur.execute.call_count == 1

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_a_database_error_raises(self, mock_get_conn):
        mock_get_conn.side_effect = pymysql.err.OperationalError(2003, "database down")

        with pytest.raises(DatabaseError):
            get_security_events(days=1)
        with pytest.raises(DatabaseError):
            count_security_events(1)


# ─── get_user_api_activity_summary (multi-result-set) ───────────────────────

class TestGetUserApiActivitySummary:
    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_handles_2_result_sets(self, mock_get_conn):
        cur = MagicMock()
        cur.fetchone.return_value = (500, 480, 20, 25,
                                      datetime(2026, 4, 1, tzinfo=timezone.utc),
                                      datetime(2026, 4, 16, tzinfo=timezone.utc),
                                      45.2)
        cur.fetchall.return_value = [
            ("/auth/login", "POST", 50, datetime(2026, 4, 16, tzinfo=timezone.utc)),
            ("/admin/users", "GET", 30, datetime(2026, 4, 15, tzinfo=timezone.utc)),
        ]
        cur.nextset.return_value = True

        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = get_user_api_activity_summary(user_id="usr-123", days=30)

        assert "summary" in result
        assert result["summary"]["total_requests"] == 500
        assert result["summary"]["successful_requests"] == 480
        assert result["summary"]["unique_endpoints"] == 25

        assert "endpoint_activity" in result
        assert len(result["endpoint_activity"]) == 2
        assert result["endpoint_activity"][0]["endpoint_path"] == "/auth/login"

        # Verify nextset was called once (between 2 result sets)
        cur.nextset.assert_called_once()

    @patch("src.Util.db.db_audit_analytics.get_connection")
    def test_returns_zeroed_on_empty(self, mock_get_conn):
        cur = MagicMock()
        cur.fetchone.return_value = None
        cur.fetchall.return_value = []
        cur.nextset.return_value = False

        conn = _make_mock_connection(cur)
        mock_get_conn.return_value = conn

        result = get_user_api_activity_summary(user_id="usr-123")

        # When fetchone returns None, summary dict is empty (no exception raised)
        assert result["summary"] == {}
        assert result["endpoint_activity"] == []
