"""Receipt-first delivery. Redis availability never changes acknowledgment."""

from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from src.routes import email_webhooks as routes


EVENT = {"id": "body_id_ignored", "type": "email.delivered", "data": {"email_id": "re_msg_1"}}
HEADERS = {"svix-id": "msg_unit_1", "svix-timestamp": "1710000000"}


def test_receipt_first_then_retry_without_a_redis_marker(monkeypatch):
    receive = Mock(side_effect=[ConnectionError, {"receipt_status": "pending", "duplicate_count": 0}])
    apply = Mock(side_effect=ConnectionError)
    monkeypatch.setattr(routes, "receive_email_provider_event", receive)
    monkeypatch.setattr(routes, "apply_email_provider_event", apply)
    with pytest.raises(ConnectionError):
        routes._persist(EVENT, HEADERS, b"original-raw")
    apply.assert_not_called()
    routes._persist(EVENT, HEADERS, b"original-raw")
    assert receive.call_args.kwargs["provider_event_id"] == "msg_unit_1"
    assert receive.call_args.kwargs["occurred_at"] == datetime.fromtimestamp(1710000000, timezone.utc).replace(tzinfo=None)
    apply.assert_called_once_with(provider="resend", provider_event_id="msg_unit_1")


@pytest.mark.parametrize("state", ["applied", "ignored", "review", "pending"])
def test_immutable_duplicate_never_reprojects_on_receipt(monkeypatch, state):
    receive = Mock(return_value={"receipt_status": state, "duplicate_count": 1})
    apply = Mock()
    monkeypatch.setattr(routes, "receive_email_provider_event", receive)
    monkeypatch.setattr(routes, "apply_email_provider_event", apply)
    routes._persist(EVENT, HEADERS, b"original-raw")
    receive.assert_called_once()
    apply.assert_not_called()


@pytest.mark.parametrize(("kind", "bounce_type", "expected"), [
    ("email.bounced", "Temporary", "ignored"), ("email.bounced", "Permanent", "pending"),
    ("email.bounced", "", "review"), ("hard_bounce", "", "pending"),
    ("email.bounced", "Undetermined", "review"), ("email.complained", "", "pending"),
    ("email.suppressed", "", "pending"), ("email.opened", "", "ignored"), ("other type", "", "ignored"),
])
def test_minimal_receipt_and_classification(kind, bounce_type, expected):
    event = {"type": kind, "id": "untrusted", "data": {
        "email_id": "id-1", "to": ["private@example.test"], "subject": "private-subject",
        "bounce": {"type": bounce_type}, "body": "sensitive-content",
    }}
    receipt = routes._receipt(event, HEADERS, b"test")
    assert receipt["status"] == expected and len(receipt["recipient_hash"]) == 32
    assert all(value not in repr(receipt) for value in ("private", "sensitive-content", "untrusted"))
