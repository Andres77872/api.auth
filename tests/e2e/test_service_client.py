"""Companion service journeys with the SDK installed in the runner image."""

import secrets
import time
from uuid import uuid4

import httpx
import pytest
from magic_auth_client import (
    AuthConflictError, AuthForbiddenError, AuthUnauthorizedError, DelegationError,
    MagicAuthClient, MagicAuthConfig,
)

from src.Util.email.mailpit import MailpitClient
from src.workers.email_worker import EmailWorker
from tests.e2e.journeys import ORIGIN, create_project, register, unique


@pytest.fixture
async def service(https_api, project):
    config = MagicAuthConfig(base_url=ORIGIN, project_hash=project.hash, user_group_hash=project.group)
    async with httpx.AsyncClient(**https_api) as pool:
        yield MagicAuthClient(config, http_client=pool)


async def test_service_sessions_remain_independent_in_a_shared_pool(service, project, member):
    username, password = unique("signup"), secrets.token_urlsafe(24)
    assert (await service.check_availability(username=username)).username_available
    signup = await service.register(username, password)
    assert not (await service.check_availability(username=username)).username_available
    other = await service.login(member.username, member.password, remember_me=True)
    assert (await service.get_profile(signup.access_token)).user_hash == signup.user.user_hash
    verified = await service.validate(token=other.access_token, include_recent_auth=True)
    assert verified.valid and verified.user.user_hash == member.hash
    assert verified.project.project_hash == project.hash
    assert verified.session["remember_me"] and verified.session["recent_auth"]
    rotated = await service.refresh(signup.refresh_token)
    assert rotated.user.user_hash == signup.user.user_hash
    await service.logout(token=rotated.access_token)
    with pytest.raises(AuthUnauthorizedError):
        await service.validate(token=rotated.access_token)
    assert (await service.validate(token=other.access_token)).valid
    data = member.client.post("/users/api-keys", data={"project_hash": project.hash}).raise_for_status().json()
    key = data["data"]
    identity = await service.validate_api_key(key["api_key"])
    assert identity.valid and identity.user.user_hash == member.hash
    member.client.delete("/users/api-keys/" + key["public_id"]).raise_for_status()
    with pytest.raises(AuthUnauthorizedError):
        await service.validate_api_key(key["api_key"])


async def test_service_notice_retry_and_receipt(service, root, member):
    # docs/USAGE/email and the v1 operation key in tests/integration/test_internal_email_receipts_real_db.py.
    address = unique("account") + "@example.com"
    with pytest.raises(AuthForbiddenError):
        await service.resolve_email_identity(address, bearer_token=member.client.cookies["access_token"])
    operator = root.cookies["access_token"]
    operation = f"v1.{int(time.time())}.{uuid4().hex}"
    notice = dict(
        recipient_email=address, template_code="delivery_operation", bearer_token=operator,
        idempotency_key=operation, variables={"status_summary": "Ready"},
    )
    receipt = await service.send_template_email(**notice)
    assert receipt.accepted
    retry = await service.send_template_email(**notice)
    lookup = await service.lookup_email_receipt(operation, bearer_token=operator)
    assert receipt.email_message_id == retry.email_message_id == lookup.email_message_id
    with pytest.raises(AuthConflictError):
        await service.send_template_email(**{**notice, "variables": {"status_summary": "Changed"}})
    worker = EmailWorker()
    worker.drain_once()
    mailbox = MailpitClient(base_url=worker.config.mailpit_api_base_url)
    message = mailbox.wait_for_message(to=address)
    assert "Ready" in message["Text"]
    status = await service.get_email_message_status(receipt.email_message_id, bearer_token=operator)
    assert status.status == "sent" and status.recipient_masked != address


async def test_delegation_returns_the_subject_and_checks_source_project(
    service, root, browser, project, member,
):
    source = create_project(root)
    subject = register(browser(), source.group)
    key = member.client.post("/users/api-keys", data={
        "project_hash": project.hash,
    }).raise_for_status().json()["data"]
    policy = dict(enabled=True, delegation_api_key=key["api_key"], trusted_clients={
        source.hash: {key["public_id"]},
    })
    identity = await service.validate_delegated_session(
        access_token=subject.client.cookies["access_token"], **policy,
    )
    assert identity.user_hash == subject.hash and identity.delegator_user_hash == member.hash
    assert identity.source_project_hash == source.hash and identity.target_project_hash == project.hash
    with pytest.raises(DelegationError) as denial:
        await service.validate_delegated_session(access_token=member.client.cookies["access_token"], **policy)
    assert denial.value.reason == "delegated_source_project_not_allowed"


async def test_credit_notice_batch_tracks_only_matching_messages(service, root):
    operator = root.cookies["access_token"]
    address = unique("recipient") + "@example.com"
    normal = await service.send_template_email(
        address, "delivery_operation", variables={"status_summary": "Ready"},
        bearer_token=operator, idempotency_key=f"v1.{int(time.time())}.{uuid4().hex}",
    )
    credit = await service.send_template_email(
        address, "email_credit_grant_notification",
        variables={"credits": "12", "expires_at": "No expiration", "action_url": ORIGIN + "/"},
        bearer_token=operator, idempotency_key=f"v1.{int(time.time())}.{uuid4().hex}",
    )
    ids = [credit.email_message_id, normal.email_message_id]
    queued, = (await service.get_credit_email_statuses(ids, bearer_token=operator)).items
    assert queued.email_message_id == credit.email_message_id and queued.status == "pending"
    EmailWorker().drain_once()
    sent, = (await service.get_credit_email_statuses(ids, bearer_token=operator)).items
    assert sent.email_message_id == credit.email_message_id and sent.status == "sent"
    assert sent.revision > queued.revision and not sent.uncertain
