"""Boundary checks for transactional email, including requests that never reach a route."""
import logging
from pathlib import Path
import shutil
import subprocess
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from src.Util import docs_site
from src.Util.api_audit_logger import APIAuditLogger
from src.Util.email.config import EmailConfigError, load_email_config
from src.middleware.api_audit import APIAuditMiddleware
from src.middleware.log_privacy import ReferrerPolicy, SafeAccessLog
from src.middleware.request_validation import RequestValidationMiddleware

ROOT = Path(__file__).resolve().parents[2]
MARK = "synthetic-marker-must-stay-private"


@pytest.mark.parametrize("name", ["email", "patreon"])
def test_host_launcher_does_not_interpret_dotenv(tmp_path, name):
    launch = tmp_path / "scripts" / f"run_{name}_worker.sh"
    launch.parent.mkdir()
    shutil.copy2(ROOT / "scripts" / launch.name, launch)
    exe = tmp_path / ".venv/bin/python"
    exe.parent.mkdir(parents=True)
    exe.write_text('#!/bin/bash\n[[ "$1" == "-m" && "$2" == src.workers.* ]]\n')
    exe.chmod(0o700)
    for line in (None, f"MAIL_FROM=Name {MARK}\n"):
        if line:
            (tmp_path / ".env").write_text(line)
        result = subprocess.run(["bash", str(launch), "--once"], capture_output=True, text=True)
        assert MARK not in result.stdout + result.stderr
        assert result.returncode == 0


def test_private_documents_are_never_served_or_indexed(tmp_path):
    public = tmp_path / "USAGE"
    public.mkdir()
    (public / "README.md").write_text("# Approved")
    private = tmp_path / "findings_161226"
    private.mkdir()
    report = private / "README.md"
    report.write_text("# " + MARK)
    (public / "alias.md").symlink_to(report)
    (public / "linked").symlink_to(private, target_is_directory=True)
    urls = dict(base_url="/documentation", version="dev")
    for name in ("findings_161226", "findings_161226/README.md", "USAGE/alias.md",
                 "USAGE/linked/README.md", "USAGE/../findings_161226/README.md"):
        for raw in (True, False):
            result = docs_site.serve(tmp_path, name, raw=raw, **urls)
            assert result.status == 404
            assert MARK not in result.body
    assert MARK not in docs_site.render_home_page(tmp_path, **urls)
    assert MARK not in docs_site.markdown_index(tmp_path, base_url="/documentation")
    assert MARK.encode() not in docs_site.search_index(tmp_path, base_url="/documentation")
    assert "Approved" in docs_site.serve(tmp_path, "USAGE/README.md", raw=True, **urls).body


def test_development_disallows_resend_even_with_test_opt_in(monkeypatch):
    for k, v in dict(APP_ENV="development", EMAIL_PROVIDER="resend", EMAIL_DELIVERY_ENABLED="true",
                     EMAIL_ALLOW_REAL_SEND_IN_TESTS="true").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(EmailConfigError, match="Mailpit"):
        load_email_config()


def test_sensitive_template_and_header_data_are_omitted():
    assert MARK not in str(APIAuditLogger.filter_sensitive_data({
        "variables": {"value": MARK}, "subject_template": MARK, "text_template": MARK, "html_template": MARK,
    }))
    assert MARK not in str(APIAuditLogger.filter_headers({
        "ReFeRer": MARK, "referrer": MARK, "Location": MARK, "Set-Cookie": MARK,
    }))
    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, "%s %s %s %s %s",
                               ("ip", "GET", "/any?" + MARK, "1.1", 405), None)
    assert SafeAccessLog().filter(record)
    assert MARK not in record.getMessage()


@pytest.mark.asyncio
@pytest.mark.parametrize("path,expected", [("/auth/password/reset", 200), ("/missing", 404)])
async def test_link_is_missing_from_audit_and_access_logs(path, expected):
    app = FastAPI()
    app.add_middleware(RequestValidationMiddleware)
    app.add_middleware(APIAuditMiddleware)
    app.add_middleware(ReferrerPolicy)

    @app.get("/auth/password/reset")
    async def endpoint():
        return {}

    with patch.object(APIAuditLogger, "log_request") as start, patch.object(APIAuditLogger, "log_response") as end, \
         patch("src.middleware.request_validation.logger", new_callable=AsyncMock) as access:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as h:
            response = await h.get(path, params={"arbitrary": MARK}, headers={"Referer": "https://example.test/?" + MARK})
        assert response.status_code == expected
        assert response.headers["referrer-policy"] == "no-referrer"
        assert start.called and end.called and access.await_count == 1
        assert start.call_args.kwargs["referer"] is None
        assert start.call_args.kwargs["request_query"] is None
        assert MARK not in str((start.call_args, end.call_args, access.await_args))


@pytest.mark.asyncio
async def test_route_referrer_policy_is_kept():
    # The MCP consent page needs strict-origin: under no-referrer its form POST carries `Origin: null`.
    app = FastAPI()
    app.add_middleware(ReferrerPolicy)

    @app.get("/oauth/authorize")
    async def page():
        return JSONResponse({}, headers={"Referrer-Policy": "strict-origin"})

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as h:
        response = await h.get("/oauth/authorize")
    assert response.headers.get_list("referrer-policy") == ["strict-origin"]


def test_error_audit_retains_classification_without_request_secrets():
    from src.Util.db import db_error_logger

    with patch.object(db_error_logger, "get_connection") as factory:
        cursor = factory.return_value.__enter__.return_value.cursor.return_value
        db_error_logger.log_error_to_database(
            "VAL_3001", "validation", MARK, 400, request_path="/auth/password/reset",
            request_query_params={"q": MARK}, error_details={"trace": MARK},
            database_error={"provider": MARK}, original_error_message=MARK, stack_trace=MARK,
        )
        assert cursor.callproc.called
        assert MARK not in str(cursor.callproc.call_args)
        assert "VAL_3001" in str(cursor.callproc.call_args)


def test_unavailable_outbox_and_empty_outbox_have_distinct_health(monkeypatch):
    from src.Util.db import db_email
    from src.Util.system_metrics import SystemMetrics

    monkeypatch.setattr(db_email, "get_email_outbox_health", lambda: {"pending_count": 0})
    healthy = SystemMetrics.get_email_outbox_metrics()
    assert healthy["status"] == "healthy" and healthy["queue_depth"] == healthy["dlq_depth"] == 0

    def unavailable():
        raise ConnectionError(MARK)

    monkeypatch.setattr(db_email, "get_email_outbox_health", unavailable)
    unknown = SystemMetrics.get_email_outbox_metrics()
    assert unknown["status"] == "unknown" and unknown["queue_depth"] is None and unknown["dlq_depth"] is None
    assert MARK not in str(unknown)
