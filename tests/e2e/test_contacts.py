"""Account journeys from docs/USAGE/users and docs/USAGE/email."""

import os
import secrets

from src.Util.email.mailpit import MailpitClient
from src.workers.email_worker import EmailWorker
from tests.e2e.journeys import login, unique


def _link_token(address, subject):
    # Drain the production outbox. Only the final SMTP destination is local.
    EmailWorker().drain_once()
    mailbox = MailpitClient(base_url=os.environ["MAILPIT_API_BASE_URL"])
    message = mailbox.wait_for_message(to=address, subject_contains=subject)
    token = mailbox.extract_activation_token(message)
    assert token, "The message did not contain an action link"
    return token


def test_email_activation_and_password_recovery(root, browser, member, project):
    address = member.username + "@example.com"
    session = member.client
    request = {"json": {"email": address}, "headers": {"Idempotency-Key": unique("email")}}
    assert session.post("/users/me/emails", **request).status_code == 202
    assert session.post("/users/me/emails", **request).status_code == 202
    pending, = session.get("/users/me/emails").raise_for_status().json()["emails"]
    assert pending["status"] == "pending" and pending["email"] == address
    identity = "/internal/email/resolve-identity"
    assert not root.post(identity, json={"email": address}).raise_for_status().json()["matched"]
    assert login(browser(), project, address, member.password).status_code == 401

    visitor = browser()
    activation = _link_token(address, "Activate")
    verify = visitor.post("/auth/email/verify", json={"token": activation})
    assert verify.status_code == 202
    assert not visitor.cookies
    assert session.get("/auth/validate").status_code == 401
    login(session, project, address, member.password).raise_for_status()
    active, = session.get("/users/me/emails").raise_for_status().json()["emails"]
    # Once activated, neither the owner nor an operator reopens activation.
    masked = root.get(f"/users/{member.hash}/emails").raise_for_status()
    assert address not in masked.text and masked.json()["emails"][0]["status"] == "activated"
    for caller, owner in ((session, "me"), (root, member.hash)):
        assert caller.post(f"/users/{owner}/emails/{active['id']}/resend").status_code == 202
    assert session.get("/users/me/emails").raise_for_status().json()["emails"][0]["status"] == "activated"
    audit = root.get("/admin/email/logs", params={"purpose": "email_activation", "status": "sent"}).raise_for_status()
    assert audit.json()["logs"] and address not in audit.text
    resolved = root.post(identity, json={"email": address}).raise_for_status().json()
    assert resolved["matched"] and resolved["user_hash"] == member.hash
    assert active["id"] == pending["id"] and active["status"] == "activated"

    request = visitor.post("/auth/password/forgot", json={"email_or_username": address})
    assert request.status_code == 202
    token = _link_token(address, "Reset")
    new_password = secrets.token_urlsafe(24)
    reset = visitor.post("/auth/password/reset", json={"token": token, "new_password": new_password})
    assert reset.status_code == 202
    assert not visitor.cookies
    assert session.get("/auth/validate").status_code == 401
    assert session.post("/auth/refresh").status_code == 401

    # Reusing the link returns the same neutral reply, but cannot change the password.
    replay = visitor.post("/auth/password/reset", json={"token": token, "new_password": member.password})
    assert replay.status_code == 202 and replay.json() == reset.json()
    assert login(visitor, project, address, member.password).status_code == 401
    login(visitor, project, address, new_password).raise_for_status()
    assert visitor.get("/users/profile").raise_for_status().json()["user_hash"] == member.hash


def test_primary_address_removal_and_operator_reset(root, browser, member, project):
    account = member.client
    reset_path = f"/users/{member.hash}/reset-password"
    assert not root.post(reset_path).raise_for_status().json()["reset_data"]["has_delivery_target"]
    addresses = [unique("contact") + "@example.com" for _ in range(2)]
    for address in addresses:
        assert account.post("/users/me/emails", json={"email": address}).status_code == 202
        token = _link_token(address, "Activate")
        assert browser().post("/auth/email/verify", json={"token": token}).status_code == 202
        login(account, project, address, member.password).raise_for_status()

    contacts = account.get("/users/me/emails").raise_for_status().json()["emails"]
    ids = {row["email"]: row["id"] for row in contacts}
    other = browser()
    login(other, project, member.username, member.password).raise_for_status()
    secondary = "/users/me/emails/" + ids[addresses[1]]
    account.post(secondary + "/primary").raise_for_status()
    assert other.get("/auth/validate").status_code == 401
    assert account.get("/users/profile").raise_for_status().json()["email"] == addresses[1]
    removed = account.delete(secondary).raise_for_status().json()
    assert removed["new_primary_email_id"] == ids[addresses[0]]
    assert account.get("/users/profile").raise_for_status().json()["email"] == addresses[0]
    assert login(browser(), project, addresses[1], member.password).status_code == 401
    assert account.post(reset_path).status_code == 403
    operator = root.get("/users/profile").raise_for_status().json()["user_hash"]
    result = root.post(reset_path, headers={"X-Expected-Operator": operator}).raise_for_status()
    assert result.json()["reset_data"]["has_delivery_target"]
    assert addresses[0] not in result.text
    password = secrets.token_urlsafe(24)
    token = _link_token(addresses[0], "Reset")
    assert browser().post("/auth/password/reset", json={"token": token, "new_password": password}).status_code == 202
    assert account.get("/auth/validate").status_code == 401
    login(browser(), project, addresses[0], password).raise_for_status()
