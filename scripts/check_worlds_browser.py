"""Exercise local, built SPAs against a private integration installation.

Launch from magic-worlds-api with its isolated Python interpreter, -I -B, and
LLM_PROFILE_TEST_MYSQL_SOCKET set to a disposable server. Vite outputs must be
under /tmp. No screenshots, credentials, links or access logs are saved.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from contextlib import AsyncExitStack, asynccontextmanager
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sys
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve()
PROJECTS = HERE.parents[2]
WORLDS = PROJECTS / "magic-worlds-api"
sys.path.insert(0, str(HERE.parent))
import dev_email_stack as stack  # noqa: E402

HOME = stack.LOCAL / "integration"
AUTH = "http://127.0.0.1:8094"
MAIL = "http://127.0.0.1:8027/api/v1"
FRONT = stack.WORLDS_ORIGIN
BFF = stack.WORLDS_API_ORIGIN
DASH = stack.DASHBOARD_ORIGIN
VERIFY = "/auth/email/verify"
RESET = "/auth/password/reset"
FORGOT = "/auth/password/forgot"
sys.path[:0] = [str(WORLDS), str(PROJECTS / "magic_auth_client" / "src")]


@asynccontextmanager
async def serve(app, origin):
    import uvicorn

    config = uvicorn.Config(app, host="127.0.0.1", port=urlsplit(origin).port, access_log=False,
                            proxy_headers=False, lifespan="off", log_level="critical")
    server = uvicorn.Server(config)
    # Bind before starting uvicorn. Never take over another development server.
    local = socket.create_server(("127.0.0.1", urlsplit(origin).port))
    worker = asyncio.create_task(server.serve(sockets=[local]))
    try:
        for _ in range(100):
            if worker.done():
                await worker
            if server.started:
                break
            await asyncio.sleep(0.03)
        if not server.started:
            raise RuntimeError("A local test port is unavailable")
        yield
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(worker, 10)
        finally:
            local.close()


def built_spa(directory):
    from starlette.applications import Starlette
    from starlette.responses import FileResponse
    from starlette.routing import Mount, Route
    from starlette.staticfiles import StaticFiles

    root = Path(directory).resolve()
    if not root.is_relative_to("/tmp") or not (root / "assets").is_dir() or not (root / "index.html").is_file():
        raise RuntimeError("Expected a built UI under /tmp")

    async def index(request):
        return FileResponse(root / "index.html", headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    return Starlette(routes=[
        Mount("/assets", StaticFiles(directory=root / "assets")),
        Route("/{rest:path}", index),
    ])


def worlds_app(meta, pool, calls):
    from fastapi import FastAPI
    from magic_auth_client import MagicAuthClient, MagicAuthConfig
    from src.routes.user import route_auth
    from src.routes import admin_credit_grants, credit_grants, credits, feature_flags, workspaces
    from src.services.auth_adapter import AuthAdapter, ProviderApiError
    from src.services.grant_config import load_grant_config
    from src.main import _provider_api_error_handler, app as full_app
    from starlette.middleware.cors import CORSMiddleware

    app = FastAPI()
    cors = next(m for m in full_app.user_middleware if issubclass(m.cls, CORSMiddleware))
    assert cors.kwargs["allow_origins"] == [FRONT]
    app.add_middleware(cors.cls, **cors.kwargs)
    app.state.cors_origins = [FRONT]
    app.state.project_hash = meta["project"]
    app.state.user_group_hash = meta["group"]
    app.state.bff_refresh_cookie_name = "mw_refresh_token"
    app.state.bff_refresh_cookie_path = "/auth"
    app.state.bff_refresh_cookie_domain = None
    app.state.bff_refresh_cookie_secure = False
    app.state.bff_refresh_cookie_samesite = "lax"
    app.state.grant_config = load_grant_config({
        "FRONTEND_PUBLIC_BASE_URL": FRONT, "EMAIL_GRANT_CREATION_ENABLED": "true",
        "EMAIL_GRANT_DISPATCH_ENABLED": "true", "EMAIL_GRANT_REFRESH_ENABLED": "true",
    })
    config = MagicAuthConfig(base_url=AUTH, timeout_seconds=5.0, user_agent="worlds-browser-test/1")
    app.state.auth_adapter = AuthAdapter(MagicAuthClient(config, http_client=pool))
    app.add_exception_handler(ProviderApiError, _provider_api_error_handler)
    app.include_router(route_auth.router)
    app.include_router(admin_credit_grants.router)
    app.include_router(credit_grants.router)
    app.include_router(credits.router)
    # Use the real access snapshot. The private harness has no event-stream transport.
    app.add_api_route("/user/me/features", feature_flags.snapshot, methods=["GET"])
    app.include_router(workspaces.router)

    @app.middleware("http")
    async def observe(request, call_next):
        result = await call_next(request)
        if request.method != "OPTIONS":
            path = request.url.path
            if path in {"/user/credits/email-grants", "/user/credits/email-grants/claim", FORGOT, VERIFY, RESET, "/user/me", "/auth/refresh", "/user/me/emails", "/auth/logout", "/auth/login"}:
                calls[(path, result.status_code)] += 1
        return result

    return app


async def capture(mail, address, action, *, exclude=None, administrative=False):
    start = time.monotonic()
    while time.monotonic() - start < 30:
        inbox = (await mail.get(MAIL + "/messages")).raise_for_status().json()
        for msg in inbox["messages"]:
            if not any(to["Address"] == address for to in msg["To"]):
                continue
            body = (await mail.get(MAIL + "/message/" + msg["ID"])).raise_for_status().json()
            match = re.search(re.escape(FRONT + action) + r"\?token=([\w-]+\.[\w-]+)", body["Text"])
            if match and match[0] != exclude:
                assert match[0] in body["HTML"] and DASH not in body["Text"]
                if administrative:
                    assert "An authorized administrator requested" in body["Text"]
                return match[0]
        await asyncio.sleep(0.25)
    raise RuntimeError("Expected synthetic mail was not captured at the Worlds origin")


async def register(api, meta):
    name = "browser_" + secrets.token_hex(7)
    password = secrets.token_urlsafe(24)
    email = name + "@example.test"
    api.cookies.clear()
    result = (await api.post(AUTH + "/auth/register", data={
        "username": name, "password": password, "user_group_hash": meta["group"],
    })).raise_for_status().json()
    return name, password, email, result


async def attach(api, session, address):
    api.cookies.clear()
    result = await api.post(AUTH + "/users/me/emails", headers={"Authorization": "Bearer " + session["access_token"]},
                            json={"email": address})
    assert result.status_code == 202, result.status_code


async def login(api, meta, name, password):
    api.cookies.clear()
    return (await api.post(AUTH + "/auth/login", data={
        "username": name, "password": password, "project_hash": meta["project"],
    })).raise_for_status().json()


async def context(browser):
    ctx = await browser.new_context(locale="en-US", service_workers="block", viewport={"width": 1240, "height": 900})
    ctx.set_default_timeout(10000)
    leaked = []

    async def guard(route):
        request = route.request
        parsed = urlsplit(request.url)
        if "token=" in request.headers.get("referer", "") or ("token=" in request.url
                and not (request.is_navigation_request() and parsed.path in {VERIFY, RESET})):
            leaked.append("sensitive URL")
        if f"{parsed.scheme}://{parsed.netloc}" in {BFF, FRONT, DASH, AUTH}:
            await route.continue_()
        else:
            await route.abort()

    await ctx.route("**/*", guard)
    return ctx, leaked


async def wait_for(predicate, seconds=12):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.1)
    raise RuntimeError("Expected browser operation did not reach the local service")


async def clean(page, fragment):
    assert page.url == FRONT + "/#/" + fragment
    assert await page.evaluate("sessionStorage.getItem('mw:auth-deeplink') === null")


async def password_form(page, link, password):
    await page.goto(link, wait_until="domcontentloaded")
    await page.locator('input[name="new-password"]').wait_for()
    await clean(page, "password-reset")
    await page.locator('input[name="new-password"]').fill(password)
    await page.locator('input[name="confirm-password"]').fill(password)
    await page.get_by_role("button", name="Reset password", exact=True).click()
    await page.get_by_text("Request received", exact=True).wait_for()


async def public(browser, api, mail, meta, calls):
    name, initial, email, session = await register(api, meta)
    await attach(api, session, email)
    proof = await capture(mail, email, VERIFY)
    guest, leaked = await context(browser)
    page = await guest.new_page()
    await page.goto(FRONT + "/#/password-reset")
    await page.goto(proof)
    await wait_for(lambda: calls[VERIFY, 200] == 1)
    await page.get_by_text("Verification request received", exact=True).wait_for()
    await clean(page, "verify-email")
    await page.reload()
    await page.get_by_text("This link is missing its token.", exact=True).wait_for()
    await page.go_back()
    assert "token=" not in page.url and calls[VERIFY, 200] == 1 and not leaked
    print("PASS browser activation, clean address, reload and Back without a second submission", flush=True)

    async def forgot(identifier):
        return await page.evaluate("""async ([url, name]) => {
            const response = await fetch(url, {method: 'POST', credentials: 'omit',
                headers: {'Content-Type': 'application/json'}, body: JSON.stringify({email_or_username: name})})
            return [response.status, await response.json(), response.headers.get('Retry-After')]
        }""", [BFF + FORGOT, identifier])

    known = await forgot(email)
    unknown = await forgot("missing-" + secrets.token_hex(6) + "@example.test")
    assert known == unknown == [200, {"success": True, "message": "Request received."}, None]
    link = await capture(mail, email, RESET)
    # The same public recipient budget applies to a synthetic, nonexistent account.
    absent = "absent-" + secrets.token_hex(8) + "@example.test"
    for _ in range(3):
        assert await forgot(absent) == known
    status, limited, retry = await forgot(absent)
    assert status == 429 and int(retry) == limited["error"]["retry_after_seconds"] > 0
    print("PASS neutral account pair and browser-visible Retry-After", flush=True)

    changed = secrets.token_urlsafe(25)
    await password_form(page, link, changed)
    assert calls[RESET, 200] == 1
    await page.reload()
    await page.get_by_text("This link is invalid or expired", exact=True).wait_for()
    assert calls[RESET, 200] == 1 and not leaked
    await guest.close()
    await login(api, meta, name, changed)
    print("PASS signed-out browser reset and independent password login", flush=True)

    # A different real user opens the already consumed verification link.
    _, _, _, other = await register(api, meta)
    owner, leaked = await context(browser)
    signed = await owner.new_page()
    await signed.goto(FRONT + "/#/verify-email")
    await signed.get_by_text("This link is missing its token.", exact=True).wait_for()
    await signed.evaluate("""session => {
        localStorage.setItem('magic_worlds:token', JSON.stringify({
            loginId: crypto.randomUUID(), userHash: session.user.user_hash,
            token: session.access_token, user: session.user,
        }))
    }""", other)
    await signed.goto(proof)
    await wait_for(lambda: calls[VERIFY, 200] == 2)
    await signed.get_by_text("Verification request received", exact=True).wait_for()
    await clean(signed, "verify-email")
    assert calls["/user/me", 200] and calls["/user/me/emails", 200]
    assert await signed.evaluate("""hash => JSON.parse(localStorage.getItem('magic_worlds:token')).userHash === hash""",
                                 other["user"]["user_hash"])
    assert not leaked
    await owner.close()
    print("PASS an unrelated login remains current after a used verification link", flush=True)

    fallback, leaked = await context(browser)
    await fallback.add_init_script("""if (location.pathname === '/auth/email/verify') {
        history.replaceState = () => { throw new DOMException('rejected') }
    }""")
    disabled = await fallback.new_page()
    await disabled.goto(proof, wait_until="commit")
    await wait_for(lambda: calls[VERIFY, 200] == 3)
    await disabled.get_by_text("Verification request received", exact=True).wait_for()
    await clean(disabled, "verify-email")
    assert not leaked
    await fallback.close()
    print("PASS blocked History API uses a clean full replacement", flush=True)

    await owner_test(browser, api, mail, meta, calls)


async def owner_test(browser, api, mail, meta, calls):
    previous = calls[VERIFY, 200]
    # Exercise the real browser refresh cookie. A valid activation must reject
    # the old login through the session coordinator, without a logout command.
    username, password, own_email, account = await register(api, meta)
    await attach(api, account, own_email)
    own_link = await capture(mail, own_email, VERIFY)
    mine, leaked = await context(browser)
    signed_in = await mine.new_page()
    await signed_in.goto(FRONT + "/#/verify-email")
    await signed_in.get_by_text("This link is missing its token.", exact=True).wait_for()
    assert await signed_in.evaluate("""async ([base, username, password]) => {
        const reply = await fetch(base + '/auth/login', {
            method: 'POST', credentials: 'include', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({username, password}),
        })
        if (!reply.ok) return reply.status
        const session = await reply.json()
        if (session.refresh_token) return 0
        localStorage.setItem('magic_worlds:token', JSON.stringify({
            loginId: crypto.randomUUID(), userHash: session.user.user_hash,
            token: session.access_token || session.session_token, user: session.user,
        }))
        return reply.status
    }""", [BFF, username, password]) == 200
    assert any(c["name"] == "mw_refresh_token" and c["httpOnly"] for c in await mine.cookies())
    await signed_in.goto(own_link)
    await wait_for(lambda: calls[VERIFY, 200] == previous + 1 and calls["/auth/refresh", 401] > 0)
    await signed_in.get_by_text("Verification request received", exact=True).wait_for(state="visible")
    assert await signed_in.evaluate("localStorage.getItem('magic_worlds:token') === null")
    await clean(signed_in, "verify-email")
    assert not leaked and calls["/auth/logout", 200] == 0
    await mine.close()
    print("PASS same-owner activation expired only after protected read and refresh denial", flush=True)


async def activate(api, mail, session, email):
    await attach(api, session, email)
    proof = await capture(mail, email, VERIFY)
    api.cookies.clear()
    response = await api.post(AUTH + VERIFY, json={"token": proof.split("?token=")[1]})
    assert response.status_code == 202


async def operator(api, mail, meta):
    password = next(line.split("=", 1)[1] for line in (HOME / "setup.env").read_text().splitlines()
                    if line.startswith("BOOTSTRAP_ROOT_PASSWORD="))
    root = await login(api, meta, "root", password)
    api.cookies.clear()
    address = "console-capture@example.test"
    rows = (await api.get(AUTH + "/users/me/emails", headers={
        "Authorization": "Bearer " + root["access_token"],
    })).raise_for_status().json()["emails"]
    if not rows:
        await activate(api, mail, root, address)
    else:
        assert len(rows) == 1 and rows[0]["email"] == address and rows[0]["status"] == "activated"
    return password, address


async def dashboard_reset(page, browser, api, mail, meta, calls, root_password):
    async def request_reset(session, expected):
        target = session["user"]["user_hash"]
        await page.goto(DASH + "/users/" + target)
        await page.get_by_role("button", name="Actions", exact=True).click()
        await page.get_by_role("menuitem", name="Send password reset").click()
        async def submit(label):
            async with page.expect_response(
                lambda r: r.request.method == "POST" and r.url.endswith("/reset-password"),
            ) as event:
                await page.get_by_role("button", name=label, exact=True).click()
            return await event.value

        if not expected:
            # This profile alone uses a short proof window. Let the real signed proof expire.
            await asyncio.sleep(stack.BROWSER_REAUTH_SECONDS + 1)
        response = await submit("Send link")
        if not expected:
            assert response.status == 401 and (await response.json())["error"]["code"] == "AUTH_1008"
        if response.status == 401:
            await page.get_by_label("Current operator password", exact=True).fill(root_password)
            count = calls["dashboard_reset", 200]
            await page.get_by_role("button", name="Sign in again", exact=True).click()
            await page.get_by_role("button", name="Confirm and send link", exact=True).wait_for()
            assert calls["dashboard_reset", 200] == count and calls["dashboard_reset", 401] == 1
            response = await submit("Confirm and send link")
            print("PASS expired operator proof required login and explicit reconfirmation", flush=True)
        assert response.url == AUTH + "/users/" + target + "/reset-password" and response.status == 200
        assert not response.request.post_data
        assert await response.request.header_value("x-expected-operator")
        result = await response.json()
        assert result["user"]["user_hash"] == target and result["reset_data"]["has_delivery_target"] is expected
        assert bool(result["reset_data"]["expires_at"]) is expected
        message = "Reset request accepted for delivery" if expected else "No link was queued"
        await page.get_by_text(message, exact=False).first.wait_for()

    _, _, _, no_email = await register(api, meta)
    await request_reset(no_email, False)
    print("PASS dashboard reports no eligible destination without an expiry", flush=True)
    name, password, email, session = await register(api, meta)
    await activate(api, mail, session, email)
    api.cookies.clear()
    assert (await api.post(AUTH + FORGOT, json={"email_or_username": email})).status_code == 202
    old = await capture(mail, email, RESET)
    await request_reset(session, True)
    link = await capture(mail, email, RESET, exclude=old, administrative=True)
    replacement = secrets.token_urlsafe(25)
    async with new_guest(browser) as (guest, leaked):
        recipient = await guest.new_page()
        previous = calls[RESET, 200]
        await password_form(recipient, old, secrets.token_urlsafe(25))
        await login(api, meta, name, password)
        await password_form(recipient, link, replacement)
        await login(api, meta, name, replacement)
        assert not leaked and calls[RESET, 200] == previous + 2
        await recipient.reload()
        await recipient.get_by_text("This link is invalid or expired", exact=True).wait_for()
        assert "token=" not in recipient.url and calls[RESET, 200] == previous + 2
    print("PASS dashboard supersedes public reset and only the new link changes the password in a guest browser", flush=True)


@asynccontextmanager
async def new_guest(browser):
    guest, leaked = await context(browser)
    try:
        assert not await guest.cookies()
        yield guest, leaked
    finally:
        await guest.close()


async def dashboard_templates(page, mail, address):
    for code in ("email_activation", "password_reset", "admin_password_reset", "security_notification",
                 "delivery_operation", "email_credit_grant_notification", "patreon_link_proof"):
        await page.goto(DASH + "/email-templates/" + code)
        await page.locator("iframe[title='Email preview']").wait_for()
        await page.get_by_role("button", name="Send test").and_(page.locator(":enabled")).wait_for()
    print("PASS dashboard confirmed all seven catalog previews", flush=True)
    await page.goto(DASH + "/email-templates/delivery_operation")
    subject = "Draft " + secrets.token_hex(5)
    await page.get_by_label("Subject", exact=True).fill(subject)
    send = page.get_by_role("button", name="Send test")
    await send.click()
    await page.get_by_text("Test accepted by the capture service.", exact=True).first.wait_for()
    inbox = (await mail.get(MAIL + "/messages")).raise_for_status().json()
    messages = [msg for msg in inbox["messages"] if msg["Subject"] == "[TEST] " + subject]
    assert len(messages) == 1 and [entry["Address"] for entry in messages[0]["To"]] == [address]
    print("PASS dashboard captured exactly one unsaved draft at the verified operator address", flush=True)
    await page.get_by_role("button", name="Save", exact=True).click()
    await page.get_by_text("Saved Delivery update as version", exact=False).first.wait_for()
    await page.get_by_role("button", name="Send test").and_(page.locator(":enabled")).wait_for()
    assert await page.get_by_label("Subject", exact=True).input_value() == subject
    print("PASS dashboard saved a server-previewed version", flush=True)


async def dynamic_draft(page):
    code = "capture_" + secrets.token_hex(6)
    await page.goto(DASH + "/email-templates")
    await page.get_by_role("button", name="Create template", exact=True).click()
    dialog = page.get_by_role("dialog")
    await dialog.get_by_label("Code", exact=True).fill(code)
    await dialog.get_by_label("Variables", exact=True).fill("notice")
    await dialog.get_by_role("checkbox", name="$notice").check()
    await dialog.get_by_label("Subject", exact=True).fill("Operations")
    await dialog.get_by_label("HTML body", exact=True).fill("<p>$notice</p>")
    await dialog.get_by_label("Plain-text body", exact=True).fill("$notice")
    create = dialog.get_by_role("button", name="Create template", exact=True)
    await create.and_(page.locator(":enabled")).wait_for()
    # Editing only the alternate body after preview must invalidate approval immediately.
    async with page.expect_response(lambda r: r.url == AUTH + "/admin/email-templates/preview-new"
                                    and r.request.method == "POST") as result:
        await dialog.get_by_label("Plain-text body", exact=True).fill("Details $notice")
        assert await create.is_disabled()
    assert (await result.value).status == 200
    await create.click()
    await page.wait_for_url(DASH + "/email-templates/" + code)
    await page.get_by_role("button", name="Send test").and_(page.locator(":enabled")).wait_for()
    other = await page.context.new_page()
    await other.goto(page.url)
    await other.get_by_role("button", name="Send test").and_(other.locator(":enabled")).wait_for()
    for tab, title in ((page, "First edit"), (other, "Second edit")):
        await tab.get_by_label("Subject", exact=True).fill(title)
        await tab.get_by_role("button", name="Save", exact=True).and_(tab.locator(":enabled")).wait_for()
    for tab, expected in ((page, 200), (other, 409)):
        async with tab.expect_response(lambda r: r.url == AUTH + "/admin/email-templates/" + code
                                       and r.request.method == "PUT") as saved:
            await tab.get_by_role("button", name="Save", exact=True).click()
        assert (await saved.value).status == expected
    await other.get_by_text("A newer revision is available", exact=False).first.wait_for()
    assert await other.get_by_label("Subject", exact=True).input_value() == "Second edit"
    assert await other.get_by_role("button", name="Send test").is_disabled()
    await other.close()
    await page.reload()
    assert await page.get_by_label("Subject", exact=True).input_value() == "First edit"
    print("PASS dynamic preview, creation and concurrent edits with draft preserved on conflict", flush=True)


async def dashboard(browser, api, mail, meta, calls, *, templates_only=False):
    password, address = await operator(api, mail, meta)
    async with new_guest(browser) as (operator_ctx, leaked):
        page = await operator_ctx.new_page()

        def count(response):
            path = urlsplit(response.url).path
            if response.url.startswith(AUTH + "/"):
                group = "template" if path.startswith("/admin/email-templates") else (
                    "reset" if path.endswith("/reset-password") else
                    "login" if path == "/auth/platform/login" else "other"
                )
                calls["dashboard_" + group, response.status] += 1
        page.on("response", count)
        await page.goto(DASH + "/login")
        await page.locator("input[name=username]").fill("root")
        await page.locator("input[name=password]").fill(password)
        await page.get_by_role("button", name="Sign in", exact=True).click()
        await page.wait_for_url(lambda url: url == DASH + "/")
        assert any(c["httpOnly"] and c["name"] == "access_token" for c in await operator_ctx.cookies())
        assert await page.evaluate("""() => [localStorage,sessionStorage].every(s =>
            !Object.keys(s).some(k => /access_token|refresh_token|password/.test(k)))""")
        print("PASS dashboard platform login and session cookies", flush=True)
        if not templates_only:
            await dashboard_reset(page, browser, api, mail, meta, calls, password)
        await dashboard_templates(page, mail, address)
        await dynamic_draft(page)
        assert not leaked


async def returning_visitor(ctx, session):
    """Start a new test tab with a real account session and local preview state."""
    bootstrap = await ctx.new_page()
    await bootstrap.goto(FRONT + "/#/verify-email")
    await bootstrap.get_by_text("This link is missing its token.", exact=True).wait_for()
    await bootstrap.evaluate("""session => {
        localStorage.setItem("magic_worlds:token", JSON.stringify({
            loginId: crypto.randomUUID(), userHash: session.user.user_hash,
            token: session.access_token, user: session.user,
        }))
        localStorage.setItem("magic_worlds:app-warning-accepted:v1","accepted")
    }""", session)
    await bootstrap.close()
    return await ctx.new_page()


async def browser_batch(browser, root, base, address):
    """Lose the response after commit. Reload and explicitly recover the original operation."""
    async with new_guest(browser) as (ctx, leaked):
        page = await returning_visitor(ctx, root)
        created = []

        async def lose_admission(route):
            if route.request.method != "POST":
                await route.continue_()
                return
            result = await route.fetch(max_redirects=0)
            if result.status == 201:
                created.extend(await result.json())
            await route.abort("connectionclosed")

        async def open_form():
            await page.get_by_role("button", name="Email grants", exact=True).click()
            await page.get_by_role("button", name="Create", exact=True).click()
            await page.get_by_label("Email addresses", exact=True).wait_for()

        await page.route(base, lose_admission)
        await page.goto(FRONT + "/#/admin/credit-codes")
        await open_form()
        await page.get_by_label("Email addresses", exact=True).fill(address)
        await page.get_by_label("Credits", exact=True).fill("12")
        submit = page.get_by_role("button", name="Create grants", exact=True)
        await submit.click()
        pending = page.get_by_role("button", name="Check pending batch", exact=True)
        await pending.and_(page.locator(":enabled")).wait_for()
        assert await submit.is_disabled() and len(created) == 1
        grant, = created
        assert grant["label"] is None and grant["credits"] == 12
        assert await page.evaluate("""email => {
            const pending = Object.keys(sessionStorage).filter(k => k.startsWith("mw:email-grant-operation:"))
            return pending.length === 1 && /^[0-9a-f]{32}$/.test(sessionStorage.getItem(pending[0]))
                && !JSON.stringify(sessionStorage).includes(email)
        }""", address)
        await page.reload()
        await open_form()
        async with page.expect_response(lambda r: r.url == base + "/batches/lookup" and r.request.method == "POST") as event:
            await pending.click()
        receipt = await event.value
        assert receipt.status == 200 and (await receipt.json())[0]["grant_id"] == grant["grant_id"]
        url = base + "/batches/" + grant["batch_id"] + "/notifications"
        async with page.expect_response(lambda r: r.url == url and r.request.method == "POST") as event:
            await page.get_by_role("button", name="Resume notifications").click()
        sent = await event.value
        assert sent.status == 200 and (await sent.json())["accepted"] == 1
        await page.get_by_text("Notifications · Accepted 1", exact=False).first.wait_for()
        assert not leaked and len(created) == 1
        assert await page.evaluate("""!Object.keys(sessionStorage).some(k =>
            k.startsWith("mw:email-grant-operation:"))""")
        print("PASS browser recovered the committed batch after lost response and reload without resubmitting",
              flush=True)
        return grant


async def credit_link(browser, api, mail, meta, calls):
    """An actual invitation opens the profile. Only active addresses confer credit."""
    from src.database.mysql.connection import transaction_cursor

    base = BFF + "/admin/credits/email-grants"
    offers = BFF + "/user/credits/email-grants"
    destination = FRONT + "/#/profile?claimEmailCredits=1"
    name, password, address, first = await register(api, meta)
    await activate(api, mail, first, address)
    owner = await login(api, meta, name, password)
    _, _, _, other = await register(api, meta)
    secret = next(line.split("=", 1)[1] for line in (HOME / "setup.env").read_text().splitlines()
                  if line.startswith("BOOTSTRAP_ROOT_PASSWORD="))
    root = await login(api, meta, "root", secret)
    api.cookies.clear()
    grant = await browser_batch(browser, root, base, address)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        inbox = (await mail.get(MAIL + "/messages")).raise_for_status().json()
        invitation = None
        for msg in inbox["messages"]:
            if not any(to["Address"] == address for to in msg["To"]):
                continue
            body = (await mail.get(MAIL + "/message/" + msg["ID"])).raise_for_status().json()
            if destination in body["Text"]:
                assert f'href="{destination}"' in body["HTML"] and "12" in body["Text"]
                invitation = destination
                break
        if invitation:
            break
        await asyncio.sleep(0.25)
    assert invitation == destination

    async def verify_balance(total):
        async with transaction_cursor() as (_, cur):
            await cur.execute(
                """SELECT COUNT(*) AS n, COALESCE(SUM(p.amount),0) AS amount,
                       COALESCE(MAX(a.promotional_credits),0) AS balance
                   FROM credit_promotion p JOIN credit_account a ON a.user_id=p.user_id
                   JOIN tb_user u ON u.user_id=a.user_id
                   WHERE p.source='email_credit_grant' AND p.source_id=%s AND u.user_hash=%s""",
                (grant["grant_id"], owner["user"]["user_hash"]),
            )
            record = await cur.fetchone()
            assert record["n"] == int(total > 0) and record["amount"] == record["balance"] == total
            await cur.execute("SELECT COUNT(*) AS n FROM credit_promotion WHERE source='email_credit_grant'")
            assert (await cur.fetchone())["n"] == int(total > 0)

    async def open_profile(session, eligible):
        async with new_guest(browser) as (ctx, leaked):
            page = await returning_visitor(ctx, session)
            async with page.expect_response(lambda r: r.url == offers and r.request.method == "GET") as result:
                await page.goto(invitation)
            response = await result.value
            assert response.status == 200 and (await response.json())["total_credits"] == (12 if eligible else 0)
            if eligible:
                await page.get_by_text("Credits claimed", exact=True).first.wait_for()
                assert calls["/user/credits/email-grants/claim", 200] == 1
            assert not leaked

    await open_profile(other, False)
    await verify_balance(0)
    api.cookies.clear()
    check = await api.get(offers, headers={"Authorization": "Bearer " + owner["access_token"]})
    assert check.status_code == 200 and check.json()["total_credits"] == 12
    print("PASS verified account can read the expected offer",flush=True)
    await open_profile(owner, True)
    await verify_balance(12)
    again = await api.post(offers + "/claim", headers={"Authorization": "Bearer " + owner["access_token"]})
    assert again.status_code == 200 and again.json()["credits_added"] == 0
    await open_profile(owner, False)
    await verify_balance(12)
    print("PASS actual invitation, no grant for another account, one promotion of 12 after repeat claim and reload",
          flush=True)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("worlds", type=Path)
    parser.add_argument("--owner-only", action="store_true")
    parser.add_argument("--credits-only", action="store_true")
    parser.add_argument("--dashboard", type=Path)
    parser.add_argument("--dashboard-only", action="store_true")
    parser.add_argument("--templates-only", action="store_true")
    args = parser.parse_args()
    if (args.dashboard_only or args.templates_only) and not args.dashboard:
        parser.error("Dashboard assets are required")
    if not __debug__ or not sys.flags.isolated:
        raise RuntimeError("Run with assertions and -I -B")
    socket = Path(os.environ["LLM_PROFILE_TEST_MYSQL_SOCKET"]).resolve()
    if not socket.is_relative_to("/tmp") or not socket.is_socket():
        raise RuntimeError("Expected a private MySQL socket under /tmp")
    stack._check_profile(HOME, stack.BROWSER_API_PORT)
    meta = json.loads((HOME / "instance.json").read_text())
    os.environ["CORS_ORIGINS"] = FRONT
    import httpx
    from playwright.async_api import async_playwright
    from tests import conftest, db_harness
    from src.services.auth_adapter import build_provider_cookie_jar

    assert Path(conftest.__file__).resolve().is_relative_to(WORLDS)
    calls = Counter()
    async with AsyncExitStack() as cleanup:
        db, _ = await cleanup.enter_async_context(db_harness.isolated_database(
            "mw_browser_", server={"unix_socket": str(socket), "user": "root"}, maxsize=8,
        ))
        await db_harness.provision(db)
        await cleanup.enter_async_context(db_harness.application_runtime(db))
        pool = await cleanup.enter_async_context(httpx.AsyncClient(
            base_url=AUTH, trust_env=False, cookies=build_provider_cookie_jar(), timeout=10,
        ))
        api = await cleanup.enter_async_context(httpx.AsyncClient(trust_env=False, timeout=10))
        mail = await cleanup.enter_async_context(httpx.AsyncClient(trust_env=False, timeout=10))
        await cleanup.enter_async_context(serve(worlds_app(meta, pool, calls), BFF))
        await cleanup.enter_async_context(serve(built_spa(args.worlds), FRONT))
        if args.dashboard:
            await cleanup.enter_async_context(serve(built_spa(args.dashboard), DASH))
        pw = await cleanup.enter_async_context(async_playwright())
        browser = await pw.chromium.launch(
            headless=True, args=["--disable-background-networking"], executable_path=os.getenv("CHROMIUM_EXECUTABLE"),
        )
        cleanup.push_async_callback(browser.close)
        try:
            if args.credits_only:
                await credit_link(browser, api, mail, meta, calls)
                return
            if args.owner_only:
                await owner_test(browser, api, mail, meta, calls)
            elif not (args.dashboard_only or args.templates_only):
                await public(browser, api, mail, meta, calls)
                await credit_link(browser, api, mail, meta, calls)
            if args.dashboard:
                await dashboard(browser, api, mail, meta, calls, templates_only=args.templates_only)
        except Exception as exc:
            # Playwright exceptions can contain the entire current address. Keep only codes and line numbers.
            import traceback
            lines = [frame.lineno for frame in traceback.extract_tb(exc.__traceback__) if frame.filename == __file__]
            print("Browser check failed", type(exc).__name__, lines, "status counts", dict(calls), flush=True)
            raise SystemExit(1) from None


if __name__ == "__main__":
    asyncio.run(main())
