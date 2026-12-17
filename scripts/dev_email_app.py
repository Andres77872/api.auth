"""Local Mailpit landing pages. The release entrypoint uses src.main directly."""

import os
from pathlib import Path
import secrets

from starlette.responses import HTMLResponse
from starlette.types import Receive, Scope, Send

if (os.getenv("APP_ENV") != "development" or os.getenv("EMAIL_DEV_LANDING") != "true"
        or os.getenv("EMAIL_PROVIDER") != "mailpit"
        or os.getenv("MAILPIT_SMTP_HOST") not in {"mailpit", "127.0.0.1", "::1"}):
    raise RuntimeError("Development mail pages require the local capture profile")

# Verify the explicit capture settings before importing application configuration.
from src.main import app as api  # noqa: E402

_PAGE = Path(__file__).with_name("dev_email_link.html").read_text(encoding="utf-8")
_PAGES = {
    "/auth/email/verify": _PAGE,
    "/auth/password/reset": _PAGE,
    "/auth/patreon/link/confirm": Path(__file__).with_name("dev_patreon_link.html").read_text(encoding="utf-8"),
}


async def app(scope: Scope, receive: Receive, send: Send):
    if scope["type"] == "http" and scope["method"] == "GET" and scope["path"] in _PAGES:
        nonce = secrets.token_urlsafe(24)
        response = HTMLResponse(
            _PAGES[scope["path"]].replace("__NONCE__", nonce),
            headers={
                "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": (
                    f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
                ),
            },
        )
        return await response(scope, receive, send)
    return await api(scope, receive, send)
