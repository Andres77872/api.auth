"""Validate complete Patreon JSON:API reads before using them as evidence.

Webhook notifications are deliberately handled separately. They need not
contain all relationships, and never authorize a tier transition.
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping
from urllib.parse import parse_qs, urljoin, urlsplit

# Bound decompressed pages, the legacy materialized response, and identity
# tracking per campaign. Reaching a bound aborts reconciliation, never truncates.
PAGE_BYTES = 8 * 1024 * 1024
MATERIALIZED_BYTES = 32 * 1024 * 1024
MAX_MEMBERS = 100_000
MAX_PAGES = 500
MAX_CURSOR_BYTES = 2_048
MAX_TIERS_PER_MEMBER = 128


class InvalidDocument(ValueError):
    """Contains a fixed reason code only, never the received content."""


def _object(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise InvalidDocument("invalid_object")
    return value


def _id(resource: Any, kind: str) -> str:
    obj = _object(resource)
    value = obj.get("id")
    if (obj.get("type") != kind or not isinstance(value, str) or not value
            or len(value) > 255 or value.strip() != value or not value.isprintable()):
        raise InvalidDocument("invalid_identity")
    return value


def _zero_amount(value: Any) -> bool:
    return type(value) is int and value == 0


def _free_tiers(included: list) -> set[str]:
    # A free member can have a tier relationship and no patron_status. Only
    # relax the consistency check for an unambiguous, zero-cost resource.
    free, seen = set(), set()
    for resource in included:
        if resource.get("type") == "tier":
            key = _id(resource, "tier")
            if key in seen:
                raise InvalidDocument("duplicate_included_tier")
            seen.add(key)
            attrs = resource.get("attributes")
            if isinstance(attrs, Mapping) and _zero_amount(attrs.get("amount_cents")):
                free.add(key)
    return free


def member_fields(item: Any, *, campaign_id: str | None = None, member_id: str | None = None,
                  free_tiers: set[str] | None = None) -> tuple[str, str]:
    mid = _id(item, "member")
    attrs = _object(item.get("attributes"))
    rel = _object(item.get("relationships"))
    user = _id(_object(rel.get("user")).get("data"), "user")
    campaign = _id(_object(rel.get("campaign")).get("data"), "campaign")
    if (member_id is not None and member_id != mid) or (campaign_id is not None and campaign_id != campaign):
        raise InvalidDocument("identity_mismatch")
    tiers = _object(rel.get("currently_entitled_tiers")).get("data")
    if not isinstance(tiers, list) or len(tiers) > MAX_TIERS_PER_MEMBER:
        raise InvalidDocument("missing_tier_relationship")
    tier_ids = {_id(tier, "tier") for tier in tiers}
    if len(tier_ids) != len(tiers):
        raise InvalidDocument("duplicate_tier")
    # A free member may have an explicit null status. An omitted field is
    # unknown. Never infer termination from an inconsistent paid relationship.
    status = attrs.get("patron_status")
    if "patron_status" not in attrs or status not in (
        None, "active_patron", "active", "former_patron", "declined_patron", "former", "declined",
    ):
        raise InvalidDocument("unknown_patron_status")
    if tiers and status not in ("active_patron", "active"):
        if not (_zero_amount(attrs.get("currently_entitled_amount_cents"))
                and free_tiers and tier_ids <= free_tiers):
            raise InvalidDocument("conflicting_tier_access")
    return mid, user


def _cursor(value: Any) -> str | None:
    if value is None:
        return None
    if (not isinstance(value, str) or not value or value.strip() != value or not value.isprintable()
            or len(value.encode("utf-8")) > MAX_CURSOR_BYTES):
        raise InvalidDocument("invalid_cursor")
    return value


def next_cursor(page: Mapping[str, Any], request_url: str) -> str | None:
    meta = _object(page.get("meta", {}))
    pagination = _object(meta.get("pagination", {}))
    cursors = _object(pagination.get("cursors", {}))
    links = _object(page.get("links", {}))
    candidates = []
    if "next" in cursors:
        candidates.append(_cursor(cursors["next"]))
    if "next_cursor" in page:
        candidates.append(_cursor(page["next_cursor"]))
    if "next" in links:
        link = links["next"]
        if link is None:
            candidates.append(None)
        else:
            if isinstance(link, Mapping):
                link = link.get("href")
            if not isinstance(link, str) or not link.strip():
                raise InvalidDocument("invalid_next_link")
            try:
                target = urlsplit(urljoin(request_url, link))
                original = urlsplit(request_url)
                values = parse_qs(target.query, keep_blank_values=True, max_num_fields=64).get("page[cursor]", [])
            except ValueError:
                raise InvalidDocument("invalid_next_link") from None
            if (target.scheme != original.scheme or target.netloc != original.netloc or target.path != original.path
                    or target.fragment or len(values) != 1):
                raise InvalidDocument("unexpected_next_link")
            # Only use the cursor. The next URL, fields and credentials always
            # come from the locally configured client.
            candidates.append(_cursor(values[0]))
    if len(set(candidates)) > 1:
        raise InvalidDocument("conflicting_cursors")
    return candidates[0] if candidates else None


def document(payload: Any, *, campaign_id: str | None = None, request_url: str = "",
             member_id: str | None = None) -> dict[str, Any]:
    obj = _object(payload)
    included = obj.get("included", [])
    if "errors" in obj or not isinstance(included, list) or any(not isinstance(r, Mapping) for r in included):
        raise InvalidDocument("invalid_document")
    free_tiers = _free_tiers(included)
    if member_id is not None:
        member_fields(obj.get("data"), member_id=member_id, free_tiers=free_tiers)
        return dict(obj)
    members = obj.get("data")
    if not isinstance(members, list) or len(members) > 1000:
        raise InvalidDocument("invalid_member_collection")
    for item in members:
        member_fields(item, campaign_id=campaign_id, free_tiers=free_tiers)
    return {**obj, "next_cursor": next_cursor(obj, request_url)}


def unique_identities(page: Mapping[str, Any], seen_members: set[bytes], seen_users: set[bytes]) -> None:
    for member in page["data"]:
        mid = hashlib.sha256(member["id"].encode()).digest()
        uid = hashlib.sha256(member["relationships"]["user"]["data"]["id"].encode()).digest()
        if mid in seen_members or uid in seen_users:
            raise InvalidDocument("duplicate_identity")
        if len(seen_members) >= MAX_MEMBERS:
            raise InvalidDocument("campaign_member_limit")
        seen_members.add(mid)
        seen_users.add(uid)
