"""Run a lost-receipt drill with the trial stack, Worlds ASGI and disposable MySQL.

Use the sibling Worlds interpreter with -I -B. Set LLM_PROFILE_TEST_MYSQL_SOCKET
to a disposable MySQL test socket under /tmp. No credentials are printed or
passed in arguments. The isolated schema is dropped even on failure.
"""
from __future__ import annotations

import asyncio
from collections import Counter
import json
import os
from pathlib import Path
import secrets
import sys
import time

HERE = Path(__file__).resolve()
PROJECTS = HERE.parents[2]
WORLDS = PROJECTS / "magic-worlds-api"
TRIAL = HERE.parents[1] / ".dev/email-local/trial"
API = "http://127.0.0.1:8093"
MAIL = "http://127.0.0.1:8026/api/v1"
FRONT = "https://app.example.test"
BASE = "/admin/credits/email-grants"
SEND = "/internal/email/send-template"
LOOKUP = "/internal/email/receipts/lookup"
STATUS = "/internal/email/message-status/batch"


async def check_capture(addresses):
    import httpx

    async with httpx.AsyncClient(trust_env=False, timeout=5) as mail:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            inbox = (await mail.get(MAIL + "/messages", params={"limit": 100})).raise_for_status().json()
            matches = [(to["Address"], msg["ID"]) for msg in inbox["messages"] for to in msg["To"]
                       if to["Address"] in addresses]
            if len(matches) >= len(addresses):
                assert Counter(to for to, _ in matches) == Counter(addresses)
                for _, mid in matches:
                    body = (await mail.get(MAIL + "/message/" + mid)).raise_for_status().json()
                    for part in ("HTML", "Text"):
                        assert FRONT + "/#/profile?claimEmailCredits=1" in body[part]
                        assert "availability" in body[part] and "12" in body[part]
                        assert "already linked" not in body[part]
                print("PASS Mailpit captured three distinct notices with a profile link and availability check")
                return
            await asyncio.sleep(0.5)
    raise RuntimeError("Mailpit did not receive the three synthetic notices")


async def capacity(browser, meta, calls):
    """Compare two synthetic public actions at idle and during the largest supported batch."""
    import httpx
    import re

    async with httpx.AsyncClient(base_url=API, trust_env=False, timeout=10) as api, \
            httpx.AsyncClient(trust_env=False, timeout=10) as mail:
        async def messages():
            return (await mail.get(MAIL + "/messages", params={"limit": 1000})).raise_for_status().json()["messages"]

        async def timed_submit(email, path, action, **kwargs):
            api.cookies.clear()
            started = time.monotonic()
            response = await api.post(path, **kwargs)
            assert response.status_code == 202, (path, response.status_code)
            returned = time.monotonic()
            while time.monotonic() - started < 45:
                for msg in await messages():
                    if not any(to["Address"] == email for to in msg["To"]):
                        continue
                    full = (await mail.get(MAIL + "/message/" + msg["ID"])).raise_for_status().json()
                    match = re.search(re.escape(API + action) + r"\?token=([\w-]+\.[\w-]+)", full["Text"])
                    if match:
                        return match[1], (round(returned - started, 3), round(time.monotonic() - started, 3))
                await asyncio.sleep(0.2)
            raise RuntimeError("Synthetic identity capture timed out")

        async def identity():
            name = "queue_" + secrets.token_hex(6)
            email = name + "@example.test"
            api.cookies.clear()
            signed = (await api.post("/auth/register", data={
                "username": name, "password": secrets.token_urlsafe(24), "user_group_hash": meta["group"],
            })).raise_for_status().json()
            proof, activation = await timed_submit(
                email, "/users/me/emails", "/auth/email/verify", json={"email": email},
                headers={"Authorization": "Bearer " + signed["access_token"]},
            )
            api.cookies.clear()
            assert (await api.post("/auth/email/verify", json={"token": proof})).status_code == 202
            _, reset = await timed_submit(
                email, "/auth/password/forgot", "/auth/password/reset", json={"email_or_username": email},
            )
            return {"activation": activation, "forgot": reset}

        baseline = await identity()
        group = secrets.token_hex(6)
        recipients = {f"load-{group}-{i}@example.test" for i in range(500)}
        created = await browser.post(BASE, headers={"Idempotency-Key": secrets.token_hex(16)},
                                     json={"emails": sorted(recipients), "credits": 1})
        assert created.status_code == 201, created.status_code
        url = BASE + "/batches/" + created.json()[0]["batch_id"] + "/notifications"
        started = time.monotonic()

        async def burst():
            for n in range(1, 26):
                accepted = await browser.post(url)
                assert accepted.status_code == 200, (n, accepted.status_code)
                assert accepted.json()["accepted"] == n * 20, (n, accepted.json()["accepted"])
            return round(time.monotonic() - started, 3)

        async def during():
            while calls[SEND] < 40:
                if time.monotonic() - started > 30:
                    raise RuntimeError("No progress in the burst")
                await asyncio.sleep(0.1)
            challenge = await identity()
            return challenge, calls[SEND]

        async def captures():
            # The capture server trims its inbox to 100. Count stable IDs as they
            # arrive, retaining no bodies, and detect distinct IDs for one recipient.
            seen = {}
            while time.monotonic() - started < 180:
                for msg in await messages():
                    for to in msg["To"]:
                        if to["Address"] in recipients:
                            old = seen.setdefault(to["Address"], msg["ID"])
                            assert old == msg["ID"]
                if len(seen) == len(recipients):
                    assert len(set(seen.values())) == len(recipients)
                    return round(time.monotonic() - started, 3)
                await asyncio.sleep(0.5)
            raise RuntimeError("Mailpit did not receive the full batch")

        collection = asyncio.create_task(captures())
        duration, (loaded, at) = await asyncio.gather(burst(), during())
        assert calls[SEND] == calls[LOOKUP] == 500
        print("PASS 500 synthetic grants, 25 tranches, admission seconds", duration,
              "identity seconds (response, capture) before", baseline, "during", loaded,
              "admissions requested by then", at, flush=True)
        print("PASS 500 unique captures, total seconds", await collection)


async def main():
    if not __debug__ or not sys.flags.isolated or sys.argv[1:] not in ([], ["--capacity"]):
        raise RuntimeError("Run with -I -B. The optional --capacity mode uses only synthetic Mailpit recipients.")
    measure = bool(sys.argv[1:])
    socket = Path(os.environ["LLM_PROFILE_TEST_MYSQL_SOCKET"]).resolve()
    if not socket.is_relative_to("/tmp") or not socket.is_socket():
        raise RuntimeError("Use an isolated MySQL socket under /tmp")
    sys.path.insert(0, str(HERE.parent))
    from dev_email_stack import _check_profile

    _check_profile(TRIAL, 8093)
    meta = json.loads((TRIAL / "instance.json").read_text())
    password = next(line.split("=", 1)[1] for line in (TRIAL / "setup.env").read_text().splitlines()
                    if line.startswith("BOOTSTRAP_ROOT_PASSWORD="))
    sys.path[:0] = [str(WORLDS), str(PROJECTS / "magic_auth_client" / "src")]
    import httpx
    from fastapi import FastAPI, HTTPException
    from magic_auth_client import MagicAuthClient, MagicAuthConfig
    from tests import conftest, db_harness  # Disable implicit dotenv loading before importing routes.
    from src.database.mysql.connection import transaction_cursor
    from src.database.mysql.credit_grant_models import EmailCreditGrantModel as Grants
    from src.routes import admin_credit_grants
    from src.services.auth_adapter import AuthAdapter, build_provider_cookie_jar
    from src.services.grant_config import load_grant_config

    assert Path(conftest.__file__).resolve().is_relative_to(WORLDS)
    app = FastAPI()
    app.include_router(admin_credit_grants.router)
    flags = {"FRONTEND_PUBLIC_BASE_URL": FRONT, "EMAIL_GRANT_CREATION_ENABLED": "true",
             "EMAIL_GRANT_DISPATCH_ENABLED": "true", "EMAIL_GRANT_REFRESH_ENABLED": "true"}
    app.state.grant_config = load_grant_config(flags)
    calls = Counter()
    stored = set()
    missed = None

    async def restrict(request):
        assert request.url.host == "127.0.0.1" and request.url.port == 8093
        assert request.url.path in {SEND, LOOKUP, STATUS, "/auth/login", "/auth/logout", "/auth/validate"}
        calls[request.url.path] += 1

    async def interrupt(response):
        nonlocal missed
        if not measure and response.request.url.path == SEND and response.status_code == 202:
            await response.aread()
            mid = response.json()["email_message_id"]
            if calls[SEND] > 3:
                assert mid in stored
                return
            assert mid not in stored
            stored.add(mid)
            if len(stored) == 2:
                missed = mid
                raise httpx.ReadTimeout("Simulated lost admission", request=response.request)

    async with httpx.AsyncClient(
        base_url=API, trust_env=False, cookies=build_provider_cookie_jar(), timeout=6,
        event_hooks={"request": [restrict], "response": [interrupt]},
    ) as pool, db_harness.isolated_database(
        "mw_grant_trial_", server={"unix_socket": str(socket), "user": "root"}, maxsize=8,
    ) as (db, _):
        await db_harness.provision(db)
        config = MagicAuthConfig(base_url=API, timeout_seconds=6.0, user_agent="worlds-trial/1")
        app.state.auth_adapter = AuthAdapter(MagicAuthClient(config, http_client=pool))
        session = (await pool.post("/auth/login", data={
            "username": "root", "password": password, "project_hash": meta["project"],
        })).raise_for_status().json()
        headers = {"Authorization": "Bearer " + session["access_token"]}
        prefix = secrets.token_hex(6)
        addresses = [f"trial-{prefix}-{i}@example.test" for i in range(3)]
        async with db_harness.application_runtime(db), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://trial", headers=headers,
        ) as browser:
            if measure:
                try:
                    await capacity(browser, meta, calls)
                finally:
                    await pool.post("/auth/logout", headers=headers)
                return
            order = {"emails": addresses, "credits": 12}
            key = {"Idempotency-Key": secrets.token_hex(16)}
            created = await browser.post(BASE, json=order, headers=key)
            assert created.status_code == 201, created.status_code
            original = created.json()
            batch = BASE + "/batches/" + original[0]["batch_id"]
            assert calls[SEND] == calls[LOOKUP] == 0
            failed = await browser.post(batch + "/notifications")
            assert failed.status_code == 503 and missed is not None and len(stored) == 3, (
                failed.status_code, len(stored), dict(calls),
            )
            before = (await browser.get(batch)).raise_for_status().json()
            unknown, = [r for r in before if r["email_admission_status"] == "uncertain"]
            assert unknown["email_message_id"] is None
            # Compress only the local backoff in the disposable database.
            async with transaction_cursor() as (_, cursor):
                await cursor.execute("UPDATE email_credit_notice SET available_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND "
                                     "WHERE email_admission_status='uncertain'")
            resumed = await browser.post(batch + "/notifications")
            assert resumed.raise_for_status().json()["accepted"] == 3
            assert (await browser.post(batch + "/notifications")).json()["accepted"] == 3
            assert calls[SEND] == 3 and calls[LOOKUP] == 4
            replayed = await browser.post(BASE, headers=key, json=order)
            assert replayed.status_code == 200
            final = replayed.json()
            assert [r["grant_id"] for r in final] == [r["grant_id"] for r in original]
            assert {r["email_message_id"] for r in final} == stored
            assert next(r for r in final if r["grant_id"] == unknown["grant_id"])["email_message_id"] == missed
            assert len(final) == 3 and sum(g["credits"] for g in final) == 36
            assert (await browser.post(BASE, headers=key, json={**order, "credits": 24})).status_code == 409
            async with transaction_cursor() as (_, cursor):
                await cursor.execute("INSERT INTO tb_user(user_id,user_hash,username,user_type) "
                                     "VALUES (9,'usr-trial','trial','consumer')")
            for _ in range(2):
                await Grants.claim_grant_for_email(user_id=9, email=addresses[1])
            async with transaction_cursor() as (_, cursor):
                await cursor.execute("SELECT promotional_credits FROM credit_account WHERE user_id=9")
                assert (await cursor.fetchone())["promotional_credits"] == 12
            print("PASS 3 grants, 36 offered, 12 claimed once, 3 admissions, 4 lookups, 1 lost receipt recovered")
            # Two callers replay the original admission while a changed intent conflicts.
            async with transaction_cursor() as (_, cursor):
                await cursor.execute("SELECT operation_key FROM email_credit_notice WHERE notice_grant_id=%s",
                                     (original[0]["grant_id"],))
                operation = (await cursor.fetchone())["operation_key"]
            send = app.state.auth_adapter.send_email_credit_grant_notification
            terms = dict(email=addresses[0], credits=12, generation=1, operation_key=operation,
                         action_url=app.state.grant_config.email_credit_grant_action_url,
                         admin_bearer_token=session["access_token"])
            twins = await asyncio.gather(send(**terms), send(**terms))
            assert twins[0] == twins[1] and twins[0]["email_message_id"] == final[0]["email_message_id"]
            try:
                await send(**{**terms, "credits": 24})
            except HTTPException as exc:
                assert exc.status_code == 409
            else:
                raise AssertionError("Changed admission unexpectedly succeeded")
            print("PASS two concurrent SDK replays recovered the original ID, changed credits returned 409")
            await check_capture(addresses)
            prior = calls["/auth/validate"]
            assert len((await browser.get(BASE)).json()["items"]) == 3
            assert calls[STATUS] == 0 and calls["/auth/validate"] == prior + 1
            query = {"grant_ids": [row["grant_id"] for row in final]}
            refreshed = (await browser.post(BASE + "/refresh-status", json=query)).raise_for_status().json()
            assert refreshed["unavailable"] == refreshed["rejected"] == refreshed["ignored"] == 0
            assert {row["email_message_id"] for row in refreshed["items"]} == stored
            assert all(row["email_delivery_status"] == "sent" and row["email_delivery_sync"] == "fresh"
                       and row["email_delivery_revision"] >= 2 and row["email_delivery_checked_at"]
                       for row in refreshed["items"])
            updated = (await browser.get(BASE)).json()["items"]
            assert all(row["email_delivery_status"] == "sent" for row in updated)
            assert calls[STATUS] == 1 and calls["/auth/validate"] == prior + 3
            print("PASS two local lists, one batch lookup, three separate session validations")
            app.state.grant_config = load_grant_config({"FRONTEND_PUBLIC_BASE_URL": FRONT})
            assert (await browser.post(BASE + "/refresh-status", json=query)).status_code == 503
            assert calls[STATUS] == 1
            assert (await browser.post(batch + "/notifications")).status_code == 503
            assert (await browser.post(BASE, headers=key, json=order)).status_code == 503
            assert (await browser.get(BASE)).json()["total"] == 3
            assert calls[SEND] == 6 and calls[LOOKUP] == 4 and len(stored) == 3
            (await pool.post("/auth/logout", headers=headers)).raise_for_status()
            assert (await browser.get(BASE)).status_code == 401
            print("PASS admission and creation paused, list available, logout denied next list")


if __name__ == "__main__":
    asyncio.run(main())
