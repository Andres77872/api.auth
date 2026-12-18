"""The API audit log stores the duration the middleware measured.

Regression (AA-19): ``sp_update_api_response`` recomputed the duration from
``request_timestamp`` and ``NOW()``, two DATETIME values without fractions of a second, so
every stored duration was a multiple of 1000 ms. The middleware measured the request but
never passed the measurement on.
"""

from __future__ import annotations

from unittest.mock import MagicMock, call, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.Util.api_audit_logger import APIAuditLogger
from src.middleware.api_audit import APIAuditMiddleware

DURATION_UPDATE = "UPDATE api_audit_log SET duration_ms = %s WHERE id = %s"


def _connection():
    cursor = MagicMock()
    conn = MagicMock()
    conn.__enter__ = MagicMock(return_value=conn)
    conn.__exit__ = MagicMock(return_value=False)
    conn.cursor.return_value = cursor
    return conn, cursor


def _log_response(**extra):
    return APIAuditLogger.log_response(
        audit_id="audit-1", response_status=200, response_body=None, response_headers=None,
        response_size_bytes=0, error_code=None, error_message=None, target_resource_type=None,
        target_resource_id=None, tags=None, security_event=False, **extra,
    )


def test_log_response_writes_the_measured_duration_after_the_procedure():
    conn, cursor = _connection()
    with patch("src.Util.api_audit_logger.get_connection", return_value=conn):
        assert _log_response(duration_ms=1234) is True

    calls = cursor.mock_calls
    procedure = next(i for i, c in enumerate(calls) if c[0] == "callproc")
    duration = calls.index(call.execute(DURATION_UPDATE, (1234, "audit-1")))
    # After the call: a database still running the previous procedure overwrites
    # duration_ms with a whole-second value, and this write must win.
    assert procedure < duration
    conn.commit.assert_called_once()


def test_log_response_without_a_measurement_leaves_the_duration_alone():
    conn, cursor = _connection()
    with patch("src.Util.api_audit_logger.get_connection", return_value=conn):
        assert _log_response() is True

    assert all(DURATION_UPDATE not in str(c) for c in cursor.mock_calls)


def _app(*, fail: bool = False) -> TestClient:
    app = FastAPI()

    @app.get("/widgets")
    async def widgets():
        if fail:
            raise RuntimeError("boom")
        return {"ok": True}

    app.add_middleware(APIAuditMiddleware)
    return TestClient(app, raise_server_exceptions=False)


def _clock(*readings: float) -> MagicMock:
    clock = MagicMock()
    clock.perf_counter.side_effect = list(readings)
    return clock


def test_middleware_passes_the_measured_duration_to_the_audit_row():
    with patch("src.middleware.api_audit.time", _clock(100.0, 100.2346)), \
         patch("src.middleware.api_audit.APIAuditLogger.log_request"), \
         patch("src.middleware.api_audit.APIAuditLogger.log_response") as log_response:
        response = _app().get("/widgets")

    assert response.status_code == 200
    assert log_response.call_args.kwargs["duration_ms"] == 234


def test_middleware_passes_the_duration_when_the_handler_raises():
    with patch("src.middleware.api_audit.time", _clock(50.0, 50.0071)), \
         patch("src.middleware.api_audit.APIAuditLogger.log_request"), \
         patch("src.middleware.api_audit.APIAuditLogger.log_response") as log_response:
        response = _app(fail=True).get("/widgets")

    assert response.status_code == 500
    assert log_response.call_args.kwargs["response_status"] == 500
    assert log_response.call_args.kwargs["duration_ms"] == 7
