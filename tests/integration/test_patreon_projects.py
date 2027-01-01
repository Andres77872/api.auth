"""Shared Patreon authority across real sessions and the optional companion SDK.

The standard disposable stack exercises HTTP, MySQL, Redis and Mailpit. Mount
magic_auth_client/src on PYTHONPATH and enable RUN_PATREON_SDK_E2E to also
exercise the public client on the same FastAPI transport.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import secrets
import threading
from contextlib import nullcontext
from unittest.mock import patch

import httpx
import pytest

from src.Util.auth_lifecycle import issue_project_token_pair
from src.Util.db import db_patreon
from src.Util.db_config import CONNECTION_CONFIG, REDIS_CONFIG
from src.Util.patreon import sync
from src.workers.email_worker import EmailWorker
from src.workers.patreon_sync_worker import PatreonSyncWorker
from tests.providers import test_patreon_link_mailpit as mail
from tests.integration.conftest import RealDBFactory

pytestmark = [pytest.mark.real_db, pytest.mark.asyncio]
ORIGIN_A = "https://a.example.test"
ORIGIN_B = "https://b.example.test"
CAMPAIGN = "campaign-mw-alpha"
ACTIVATIONS = ("immediate", "write_failure", "provider_failure", "unknown_tier", "lost_reply", "multi", "free_member")


@pytest.fixture
async def client(app, activation):
    # Each independent scenario is a separate caller. A and B still share
    # the actual request budgets, without flushing Redis or weakening limits.
    address = f"192.0.2.{ACTIVATIONS.index(activation) + 1}"
    transport = httpx.ASGITransport(app=app, client=(address, 443))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as api:
        yield api


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def configure(monkeypatch, request):
    for name in ("AUTH_EMAIL_PUBLIC_BASE_URL", "PUBLIC_AUTH_BASE_URL", "BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    for key in ("CREATOR_ACCESS_TOKEN", "PROVIDER_SUB_PEPPER", "ID_HMAC_SECRET",
                "EMAIL_HASH_PEPPER", "PROOF_TOKEN_PEPPER", "S2S_BEARER_TOKEN", "WEBHOOK_SECRET"):
        monkeypatch.setenv(f"PATREON_{key}", secrets.token_hex(32))
    payload = mail._member_payload()
    recipient = f"owner-{secrets.token_hex(8)}@example.test"
    payload["data"][0]["attributes"]["email"] = recipient
    payload["data"][0]["attributes"]["grace_period_until"] = "2027-02-01T00:00:00Z"
    provider = mail._FakePatreonAPIServer(payload).start()
    request.addfinalizer(provider.stop)
    mailbox = mail._mailpit_server().start()
    request.addfinalizer(mailbox.stop)
    for name, value in {
        "ALLOWED_ORIGINS": f"{ORIGIN_A},{ORIGIN_B}",
        "PATREON_LINKING_ENABLED": "true", "PATREON_SYNC_ENABLED": "false",
        "PATREON_S2S_ENTITLEMENT_ENABLED": "false", "PATREON_WEBHOOKS_ENABLED": "false",
        "PATREON_API_BASE_URL": provider.base_url, "PATREON_CAMPAIGN_IDS": CAMPAIGN,
        "PATREON_CAMPAIGN_TIER_MAP": json.dumps([
            {"campaign_id": CAMPAIGN, "tier_id": "tier-mw-alpha-artisan",
             "tier_code": "silver", "plan_code": "supporter", "priority": 10},
            {"campaign_id": CAMPAIGN, "tier_id": "tier-high",
             "tier_code": "gold", "plan_code": "premium", "priority": 20},
        ]),
        "EMAIL_DELIVERY_ENABLED": "true", "EMAIL_PROVIDER": "mailpit",
        "MAILPIT_SMTP_HOST": mailbox.smtp_host, "MAILPIT_SMTP_PORT": str(mailbox.smtp_port),
        "MAILPIT_API_BASE_URL": mailbox.api_base_url,
    }.items():
        monkeypatch.setenv(name, value)
    return provider, mailbox, recipient


async def post_update(client, provider):
    member = provider.member_payload["data"][0]
    body = json.dumps({"data": member, "included": provider.member_payload["included"]}).encode()
    signature = hmac.new(os.environ["PATREON_WEBHOOK_SECRET"].encode(), body, "md5").hexdigest()
    headers = {"Content-Type": "application/json", "X-Patreon-Signature": signature,
               "X-Patreon-Event": "members:pledge:update"}
    return await client.post("/webhooks/patreon", content=body, headers=headers)


@pytest.mark.parametrize("activation", ACTIVATIONS)
async def test_shared_account_lifecycle(client, real_db_conn, request, monkeypatch, activation):
    assert (CONNECTION_CONFIG["host"], REDIS_CONFIG["host"], real_db_conn.host) == (
        "mysql-test", "redis-test", "mysql-test",
    )
    provider, mailbox, recipient = configure(monkeypatch, request)
    if activation == "multi":
        monkeypatch.setenv("PATREON_CAMPAIGN_IDS", f"{CAMPAIGN},secondary")
        provider.campaigns["secondary"] = {"data": []}
    if activation == "free_member":
        initial = provider.member_payload["data"][0]
        initial["attributes"].update(patron_status=None, currently_entitled_amount_cents=0)
        initial["relationships"]["currently_entitled_tiers"]["data"][0]["id"] = "free"
        provider.member_payload["included"].append({"type": "tier", "id": "free", "attributes": {"amount_cents": 0}})
    factory = RealDBFactory(real_db_conn)
    request.addfinalizer(factory.cleanup)
    chain = factory.create_full_chain()
    user, first = chain["user"], chain["project"]
    second = factory.create_project()
    factory.link_project_to_group(second["id"], chain["project_group"]["id"])
    control = factory.create_user()
    factory.link_user_to_group(control["id"], chain["user_group"]["id"])
    root = factory.create_user(user_type="root")

    def token(owner, project):
        return issue_project_token_pair(user=owner, project=project).access_token

    ta, tb, tc, tr = token(user, first), token(user, second), token(control, second), token(root, first)
    use_sdk = os.getenv("RUN_PATREON_SDK_E2E") == "true"
    if use_sdk:
        from magic_auth_client import MagicAuthClient, MagicAuthConfig

        def sdk(project):
            config = MagicAuthConfig(base_url="http://test", project_hash=project["project_hash"])
            return MagicAuthClient(config, http_client=client)
        a, b = sdk(first), sdk(second)
        with pytest.raises(PermissionError):
            await b.get_project_patreon_status(ta)

    def count(table, condition):
        with real_db_conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) AS n FROM {table} WHERE user_id=%s AND {condition}", (user["id"],))
            value = cur.fetchone()["n"]
        real_db_conn.commit()
        return value

    async def check(link, status, tier=None):
        calls = len(provider.calls)
        for access in (ta, tb):
            response = await client.get(mail.LINK_STATUS_PATH, headers=bearer(access))
            assert response.status_code == 200
            mail._assert_no_session_or_raw_provider_leak(response, context="status")
            result = response.json()
            info = result["entitlement"]
            assert result["link_status"] == info["link_status"] == link
            assert (info["status"], info.get("tier_code")) == (status, tier)
            if link == "unlinked":
                assert not info.get("next_renewal_at") and not info.get("grace_period_until")
        internal = await client.get(
            f"/internal/users/{user['user_hash']}/entitlements",
            headers=bearer(os.environ["PATREON_S2S_BEARER_TOKEN"]),
        )
        if os.environ["PATREON_S2S_ENTITLEMENT_ENABLED"] == "true":
            assert internal.status_code == 200
            internal_info = internal.json()["entitlement"]
            assert (internal_info["link_status"], internal_info["status"], internal_info.get("tier_code")) == (link, status, tier)
        else:
            assert internal.status_code == 401
        admin = "/admin/patreon/entitlements"
        detail = await client.get(f"{admin}/{user['user_hash']}", headers=bearer(tr))
        assert detail.status_code == 200
        row = detail.json()["entitlement"]
        assert (row["link_status"], row["status"], row.get("tier_code")) == (link, status, tier)
        listing = await client.get(admin, headers=bearer(tr), params={"search": user["user_hash"], "status": status})
        assert listing.status_code == 200 and listing.json()["pagination"]["total"] == int(link != "none")
        assert (await client.get(mail.LINK_STATUS_PATH, headers=bearer(tc))).json()["link_status"] == "none"
        assert count("user_external_accounts", "provider='patreon' AND status='linked'") == int(link == "linked")
        assert len(provider.calls) == calls

    async def get_proof(access, origin):
        if use_sdk:
            account = a if access == ta else b
            reply = await account.request_patreon_link(
                access, patreon_email_hint=recipient, explicit_user_intent=True, public_base_url=origin,
            )
            assert reply.http_status == 202
        else:
            reply = await client.post(
                mail.LINK_REQUEST_PATH, headers={**bearer(access), "X-Public-Base-Url": origin},
                json={"patreon_email_hint": recipient, "explicit_user_intent": True},
            )
            assert reply.status_code == 202
        assert any(r.status == "sent" for r in EmailWorker().drain_once())
        message = mail._wait_for_proof_email(mailbox.api_base_url, recipient=recipient)
        for part in ("HTML", "Text"):
            assert origin + mail.LINK_CONFIRM_PATH in message[part]
        return mail._extract_proof_token(message)

    async def confirm(access, proof):
        return await client.post(mail.LINK_CONFIRM_PATH, json={"token": proof}, headers=bearer(access))

    await check("none", "free")
    proof = await get_proof(ta, ORIGIN_A)
    assert (await confirm(tc, proof)).status_code == 202
    with patch("src.Util.auth_flow.access_token_has_recent_auth", return_value=False):
        expired = await confirm(tb, proof)
        assert expired.status_code == 401 and expired.json()["error"]["code"] == "AUTH_1008"
        assert (await client.get(mail.LINK_STATUS_PATH, headers=bearer(tb))).status_code == 200
    assert count("patreon_link_proofs", "status='pending'") == 1
    deferred = activation not in ("immediate", "free_member")
    member = provider.member_payload["data"][0]
    tier = member["relationships"]["currently_entitled_tiers"]["data"][0]
    if activation == "provider_failure":
        provider.member_status = 503
    if activation == "unknown_tier":
        tier["id"] = "unmapped"
    consume = db_patreon.consume_patreon_proof

    def drop_reply(**kwargs):
        assert consume(**kwargs)["consume_status"] == "consumed"
        raise TimeoutError("connection lost after commit")

    fault = nullcontext()
    if activation == "write_failure":
        fault = patch.object(db_patreon, "upsert_patreon_entitlement_snapshot", side_effect=RuntimeError("offline"))
    if activation == "lost_reply":
        fault = patch.object(db_patreon, "consume_patreon_proof", side_effect=drop_reply)
    with fault:
        if use_sdk:
            response = await b.confirm_patreon_link(tb, proof_token=proof)
            if activation == "lost_reply":
                assert response.http_status == 202 and response.is_linked is None
            else:
                assert response.http_status == 200 and response.is_linked
        else:
            response = await confirm(tb, proof)
            expected = (202, "pending") if activation == "lost_reply" else (200, "linked")
            assert (response.status_code, response.json()["link_status"]) == expected
            mail._assert_no_session_or_raw_provider_leak(response, context="confirm")
    assert count("patreon_link_proofs", "status='consumed'") == 1
    assert (await confirm(ta, proof)).status_code == 202
    assert count("patreon_sync_jobs", "status='pending'") == int(deferred)
    assert count("patreon_entitlements_current", "link_status='linked'") == 1
    if deferred:
        await check("linked", "pending")
    elif activation == "free_member":
        await check("linked", "free")
    else:
        await check("linked", "active", "silver")

    monkeypatch.setenv("PATREON_SYNC_ENABLED", "true")
    monkeypatch.setenv("PATREON_S2S_ENTITLEMENT_ENABLED", "true")
    tier["id"] = "tier-mw-alpha-artisan"
    provider.member_status = 200
    worker = PatreonSyncWorker()
    try:
        if activation == "free_member":
            tier["id"] = "free"
            await worker.run_per_member_sync(user_id=user["id"])
            await check("linked", "free")
            member["attributes"].update(patron_status="active_patron", currently_entitled_amount_cents=500)
            tier["id"] = "tier-mw-alpha-artisan"
            await worker.run_per_member_sync(user_id=user["id"])
        if deferred:
            await worker.process_queued_jobs()
        if activation == "multi":
            assert sum(call["path"].endswith("/secondary/members") for call in provider.calls) == 2
        await check("linked", "active", "silver")
        assert count("patreon_sync_jobs", "status='completed'") == 1
        if use_sdk:
            # Accept the previous SDK as a read-only package on PYTHONPATH.
            # This also exercises the v1 method when only the candidate is mounted.
            import magic_auth_client
            packages = [magic_auth_client]
            if os.getenv("RUN_PATREON_PREVIOUS_SDK_E2E") == "true":
                import previous_magic_auth_client
                packages.append(previous_magic_auth_client)
            for package in packages:
                config = package.MagicAuthConfig(base_url="http://test", project_hash=first["project_hash"])
                reader = package.MagicAuthClient(config, http_client=client)
                legacy = await reader.get_patreon_link_status(ta)
                assert legacy.entitlement.tier_code == "silver"
                with patch.object(db_patreon, "get_entitlement_by_user_hash", side_effect=RuntimeError("offline")):
                    with pytest.raises(package.exceptions.AuthApiError) as error:
                        await reader.get_patreon_link_status(ta)
                    assert error.value.status_code == 503
            sa = await a.get_project_patreon_status(ta)
            sb = await b.get_project_patreon_status(tb)
            assert sa.entitlement.tier_code == sb.entitlement.tier_code == "silver"
            assert sa.eligible_tier({"silver", "gold"}) == "silver" and sb.eligible_tier({"gold"}) is None
        with patch.object(db_patreon, "get_patreon_scan_targets", side_effect=RuntimeError("db")):
            interrupted = await worker.run_per_member_sync(user_id=user["id"])
            assert interrupted.status != "completed"
        await check("linked", "active", "silver")
        tier["id"] = "tier-high"
        if activation == "immediate":
            monkeypatch.setenv("PATREON_WEBHOOKS_ENABLED", "true")
            calls = len(provider.calls)
            for _ in range(2):
                delivery = await post_update(client, provider)
                assert delivery.status_code == 200
                await check("linked", "pending", "silver")
            assert len(provider.calls) == calls
            assert count("patreon_sync_jobs", "status='pending'") == 1
            await worker.process_queued_jobs()
            assert count("patreon_sync_jobs", "status='pending'") == 0
        elif activation == "lost_reply":
            from scripts.patreon_pilot import verify_resync

            with real_db_conn.cursor() as cur:
                cur.execute("""UPDATE patreon_entitlements_current SET last_synced_at=UTC_TIMESTAMP()-INTERVAL 5 SECOND
                               WHERE user_id=%s""", (user["id"],))
            real_db_conn.commit()

            async def pilot_request(method, path):
                response = await client.request(method, path, headers=bearer(os.environ["PATREON_S2S_BEARER_TOKEN"]))
                if method == "POST":
                    assert response.status_code == 202
                    assert count("patreon_sync_jobs", "status='pending' AND expected_external_account_id IS NOT NULL") == 1
                    await worker.process_queued_jobs()
                else:
                    assert response.status_code == 200
                return response.json()

            evidence = await verify_resync(pilot_request, user_hash=user["user_hash"], expected_tier="gold", timeout=3)
            assert evidence["fresh_active_tier"]
        else:
            await worker.run_per_member_sync(user_id=user["id"])
        await check("linked", "active", "gold")
        assert count("patreon_entitlement_history", "new_status='active' AND new_tier_code='silver'") == 1
        assert count("patreon_entitlement_history", "new_status='active' AND new_tier_code='gold'") == 1
    finally:
        await worker.aclose()

    outstanding = await get_proof(tb, ORIGIN_B)
    assert outstanding != proof
    with patch("src.Util.auth_flow.access_token_has_recent_auth", return_value=False):
        rejected = await client.delete("/auth/patreon/link", headers=bearer(tb))
        assert rejected.status_code == 401 and rejected.json()["error"]["code"] == "AUTH_1008"
    assert count("patreon_link_proofs", "status='pending'") == 1
    monkeypatch.setenv("PATREON_LINKING_ENABLED", "false")
    await check("linked", "active", "gold")
    waiting, resume = threading.Event(), threading.Event()
    publish = sync.persist_member_classification

    def before_publish(**kwargs):
        waiting.set()
        assert resume.wait(15)
        return publish(**kwargs)

    async def sweep():
        other_worker = PatreonSyncWorker()
        try:
            return await other_worker.run_campaign_sync(campaign_id=CAMPAIGN)
        finally:
            await other_worker.aclose()

    async def unlink():
        removed = await client.delete("/auth/patreon/link", headers=bearer(tb))
        assert removed.status_code == 200
        await check("unlinked", "free")

    if activation == "immediate":
        # A valid but late notification arriving after unlink must be ignored.
        tier["id"] = "tier-mw-alpha-artisan"
        paused, release = asyncio.Event(), asyncio.Event()
        persist_webhook = db_patreon.accept_patreon_webhook

        async def delayed_webhook(**kwargs):
            paused.set()
            await asyncio.wait_for(release.wait(), 15)
            return persist_webhook(**kwargs)

        with patch.object(db_patreon, "accept_patreon_webhook", new=delayed_webhook):
            task = asyncio.create_task(post_update(client, provider))
            try:
                await asyncio.wait_for(paused.wait(), 8)
                await unlink()
            finally:
                release.set()
                delivered = await task
        assert delivered.status_code == 200
    else:
        with patch.object(sync, "persist_member_classification", side_effect=before_publish):
            task = asyncio.create_task(asyncio.to_thread(lambda: asyncio.run(sweep())))
            try:
                assert await asyncio.to_thread(waiting.wait, 8)
                await unlink()
            finally:
                resume.set()
                finished = await task
        assert finished.members_persisted == 0 and finished.status == "completed"
    monkeypatch.setenv("PATREON_LINKING_ENABLED", "true")
    assert (await confirm(ta, outstanding)).status_code == 202
    assert count("patreon_link_proofs", "status='revoked'") == 1
    assert count("patreon_entitlements_current", "link_status='linked'") == 0
    assert count("patreon_memberships", "status='active'") == 0
    if activation == "lost_reply":
        refused = await client.post(
            f"/internal/users/{user['user_hash']}/entitlements/patreon/resync",
            headers=bearer(os.environ["PATREON_S2S_BEARER_TOKEN"]),
        )
        assert refused.status_code == 202 and not refused.json()["accepted"]
        assert refused.json()["status"] == "degraded"
    assert count("patreon_sync_jobs", "status IN ('pending','retry','running')") == 0
    assert count("patreon_entitlement_history", "link_status='unlinked'") == 1
    await sweep()
    await check("unlinked", "free")
    for access, project in ((ta, first), (tb, second)):
        validated = (await client.get("/auth/validate", headers=bearer(access))).json()
        assert validated["valid"] and validated["project"]["project_hash"] == project["project_hash"]
        assert validated["user"]["user_hash"] == user["user_hash"]
        assert "patreon" not in validated and "entitlement" not in validated
