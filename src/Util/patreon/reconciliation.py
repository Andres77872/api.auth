"""Bounded, per-account decisions after a complete multi-campaign read."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

from src.Util.patreon import sync
from src.Util.patreon.catalog import campaign_db_id
from src.Util.patreon.security import hash_patreon_identifier


# Only retained evidence for linked members counts against this budget. Profiles
# and addresses are discarded page by page. Stop before any write on overflow.
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
MAX_OBSERVATIONS = 100_000
MAX_CAMPAIGNS = 256  # Maximum records per atomic user publication.
_MEMBER_FIELDS = ("patron_status", "last_charge_date", "last_charge_status", "next_charge_date", "grace_period_until")


@dataclass
class Account:
    owner: str = field(repr=False)
    key: str = field(repr=False)
    version: int
    user_hash: str = field(repr=False)
    observations: dict[str, bytes] = field(default_factory=dict, repr=False)
    memberships: dict[str, str] = field(default_factory=dict, repr=False)

    @property
    def absent(self) -> tuple[str, ...]:
        return tuple(self.memberships[k] for k in sorted(self.memberships.keys() - self.observations.keys()))


class Reconciliation:
    """Resolve identities from a pre-I/O read. Never adopt a new link mid-scan."""

    def __init__(self, db, config, campaigns, *, user_id=None, expected_account=None):
        self.config = config
        self.db = db
        self.subject_key = config.provider_sub_pepper
        self.id_key = config.id_hmac_secret or self.subject_key
        if not self.subject_key or not campaigns or len(campaigns) > MAX_CAMPAIGNS:
            raise sync.PatreonSyncError("Missing Patreon scan configuration or too many campaigns")
        self.campaigns = {raw: campaign_db_id(raw, config) for raw in campaigns}
        self.accounts: dict[str, Account] = {}
        self.subjects: dict[bytes, Account] = {}
        self.owners: dict[tuple[str, bytes], str] = {}
        self.size = self.count = 0
        for row in db.get_patreon_scan_targets(user_id=user_id):
            account = row["external_account_id"]
            if expected_account and account != expected_account:
                continue
            identity = row["provider_sub_hash"]
            if (not row["user_id"] or not account or not row["user_hash"] or not identity
                    or identity in self.subjects or account in self.accounts
                    or (user_id and row["user_id"] != user_id)):
                raise sync.PatreonSyncError("Inconsistent Patreon link resolution")
            target = Account(row["user_id"], account, int(row["observation_version"]), row["user_hash"])
            self.accounts[account] = self.subjects[identity] = target
        # The membership read can fail independently of account lookup. Finish
        # both reads before a provider response can trigger any downgrade.
        for row in db.list_active_patreon_memberships(user_id=user_id):
            target = self.accounts.get(row["external_account_id"])
            campaign = row["campaign_id"]
            if target is None or campaign not in self.campaigns.values():
                continue
            if row["user_id"] != target.owner or campaign in target.memberships:
                raise sync.PatreonSyncError("Inconsistent Patreon member resolution")
            target.memberships[campaign] = row["membership_id"]
            self.owners[campaign, row["member_id_hash"]] = target.key

    def observe(self, member: Mapping[str, Any]) -> bool:
        rel = member["relationships"]
        campaign = self.campaigns[rel["campaign"]["data"]["id"]]
        subject = hash_patreon_identifier(raw_id=rel["user"]["data"]["id"], kind="user", pepper=self.subject_key)
        mid = hash_patreon_identifier(raw_id=member["id"], kind="member", pepper=self.id_key)
        account = self.subjects.get(subject)
        old = self.owners.get((campaign, mid))
        if old and (account is None or old != account.key):
            raise sync.PatreonSyncError("Conflicting Patreon member and account")
        if account is None:
            return False
        if campaign in account.observations:
            raise sync.PatreonSyncError("Multiple observations for the same Patreon membership")
        attrs = member["attributes"]
        summary = {
            "id": member["id"], "type": "member",
            "attributes": {key: attrs[key] for key in _MEMBER_FIELDS if key in attrs},
            "relationships": {
                key: {"data": {"type": key, "id": rel[key]["data"]["id"]}}
                for key in ("campaign", "user")
            },
        }
        if attrs.get("patron_status") is None and attrs.get("currently_entitled_amount_cents") == 0:
            summary["attributes"]["currently_entitled_amount_cents"] = 0
        summary["relationships"]["currently_entitled_tiers"] = {"data": [
            {"type": "tier", "id": t["id"]} for t in rel["currently_entitled_tiers"]["data"]
        ]}
        evidence = json.dumps(summary, separators=(",", ":")).encode()
        self.size += len(evidence)
        self.count += 1
        if self.size > MAX_EVIDENCE_BYTES or self.count > MAX_OBSERVATIONS:
            raise sync.PatreonSyncError("Patreon reconciliation capacity exceeded")
        account.observations[campaign] = evidence
        return True

    def publish(self, account: Account, *, claim: Mapping[str, Any], worker_id: str, now):
        """Commit one user's decision and every observed or missing membership."""
        versions = {
            "user_id": account.owner, "external_account_id": account.key,
            "observation_version": account.version, "worker_id": worker_id,
            "job_id": claim.get("id") or claim.get("job_id"), "claim_version": claim.get("claim_version"),
            "all_campaigns": True,
        }
        if not account.observations:
            ids = account.absent
            if not ids:
                # A link with no recoverable membership has no snapshot FK.
                # Keep it pending, with no fabricated evidence.
                return None
            return sync.persist_absent_membership(
                {**versions, "membership_id": ids[0], "absent_ids": ids[1:]},
                config=self.config, db_module=self.db, now=now,
            )
        current = self.db.get_entitlement_by_user_hash(account.user_hash)
        if not current:
            raise sync.PatreonSyncError("Patreon link readback missing")
        context = sync.PatreonMemberPersistenceContext(
            **versions, id_hmac_secret=self.id_key, absent_ids=account.absent,
            current_snapshot=current, safe_metadata={"source": "patreon_sync_worker"},
        )
        payload = {"data": [json.loads(account.observations[k]) for k in sorted(account.observations)]}
        return sync.classify_and_maybe_persist_member_payload(
            payload, config=self.config, persistence=context, now=now, db_module=self.db,
        )
