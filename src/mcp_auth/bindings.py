"""Catalog association persistence and generation checks. No product policy lives here."""

from dataclasses import dataclass
import json
import secrets

import pymysql


@dataclass(frozen=True)
class Binding:
    id: str
    resource_id: str
    revision: int = 1
    profile: str | None = None
    legacy_key: str | None = None
    legacy_shared: bool = False
    initial_client_revision: int | None = None
    initial_resource_revision: int | None = None

    @classmethod
    def from_row(cls, row):
        return cls(row["binding_id"], row["resource_id"], row["revision"], row["profile"],
                   row["legacy_key"], bool(row["legacy_shared"]),
                   row["initial_client_revision"], row["initial_resource_revision"])

    def projection(self):
        value = {"id": self.id, "revision": self.revision, "profile": self.profile}
        if self.legacy_key:
            value.update(legacy_key=self.legacy_key, legacy_shared=self.legacy_shared)
        return value

    def accepts(self, grant):
        if "binding_id" not in grant and "binding_revision" not in grant:
            # Only untouched pairs that actually existed at migration can read an old grant.
            return (self.revision == 1 and self.profile is None
                    and self.initial_client_revision == grant.get("client_revision", 1)
                    and self.initial_resource_revision == grant.get("resource_revision", 1))
        return (self.id, self.revision) == (grant.get("binding_id"), grant.get("binding_revision"))


def new_id():
    return "bnd_" + secrets.token_hex(16)


def backfill(cur):
    """One-way bootstrap. Only untouched legacy clients can populate missing links.

    Keep each initial security generation equal to the current editing revision,
    so an already stale code, access token or refresh family cannot revive.
    The schema synchronizer and the normal startup path both call this.
    """
    cur.execute("UPDATE mcp_oauth_resources SET non_revoking_edits=0 WHERE non_revoking_edits IS NULL")
    cur.execute("SELECT client_id, resource_ids, revision FROM mcp_oauth_clients "
                "WHERE non_revoking_edits IS NULL ORDER BY client_id FOR UPDATE")
    clients = cur.fetchall()
    count = 0
    for row in clients:
        client, resources, revision = ((row["client_id"], row["resource_ids"], row["revision"])
                                       if isinstance(row, dict) else row)
        desired = set(json.loads(resources))
        cur.execute("SELECT resource_id FROM mcp_oauth_bindings WHERE client_id=%s AND enabled=1 FOR UPDATE",
                    (client,))
        present = {r["resource_id"] if isinstance(r, dict) else r[0] for r in cur.fetchall()}
        if not desired or present - desired:
            raise pymysql.DatabaseError("Inconsistent MCP links during migration")
        for resource in sorted(desired - present):
            cur.execute("INSERT INTO mcp_oauth_bindings "
                        "(binding_id,client_id,resource_id,initial_client_revision,initial_resource_revision) "
                        "SELECT %s,%s,resource_id,%s,revision FROM mcp_oauth_resources WHERE resource_id=%s",
                        (new_id(), client, revision, resource))
            if cur.rowcount != 1:
                raise pymysql.DatabaseError("Unknown resource in a legacy MCP registration")
            count += 1
        cur.execute("UPDATE mcp_oauth_clients SET non_revoking_edits=0 WHERE client_id=%s", (client,))
    return count


def security_generation(row):
    """Old writers always increment revision. Only the new catalog can exempt an edit.

    This preserves revocation by previous-version replicas during a rolling upgrade,
    even when the old writer has never heard of per-resource bindings.
    """
    exempt = row.get("non_revoking_edits") or 0
    if exempt >= row["revision"]:
        raise pymysql.DatabaseError("Invalid security generation")
    return row["revision"] - exempt


def generations(client, resource):
    link = client.binding(resource.resource_id)
    if link is None:
        return None
    return [client.security_revision or client.revision, resource.security_revision or resource.revision,
            link.id, link.revision]


def check_history(previous: Binding | None, selection):
    """Only the first activation of an original pair can import a restriction."""
    if not selection or not selection.legacy_key:
        return
    if previous and previous.legacy_key:
        if (previous.legacy_key, previous.legacy_shared) != (selection.legacy_key, selection.legacy_shared):
            raise ValueError("Historical restrictions cannot be reassigned.")
        return
    if (not previous or previous.revision != 1 or previous.profile is not None
            or previous.initial_client_revision is None or previous.initial_resource_revision is None
            or not selection.profile):
        raise ValueError("Only an original, unmodified binding can import historical restrictions.")


def reconcile(cur, client_id, resource_ids, assignments, previous):
    """Write only changed pairs while the caller holds the client and resource locks."""
    desired = set(resource_ids)
    explicit = {entry.resource_id: entry for entry in assignments or ()}
    if explicit and set(explicit) != desired:
        raise ValueError("Provide exactly one profile selection for every selected resource.")
    if assignments is None and any(row["profile"] and row["enabled"] and key not in desired
                                   for key, row in previous.items()):
        raise ValueError("Use a binding-aware editor to remove an assigned profile.")
    changes = []
    for key in sorted(desired | set(previous)):
        before = previous.get(key)
        if key not in desired:
            if before["enabled"]:
                cur.execute("UPDATE mcp_oauth_bindings SET enabled=FALSE,revision=revision+1 "
                            "WHERE binding_id=%s", (before["binding_id"],))
                changes.append(key)
            continue
        selection = explicit.get(key)
        profile = selection.profile if selection else (before or {}).get("profile")
        legacy = (before or {}).get("legacy_key")
        shared = bool((before or {}).get("legacy_shared"))
        if selection and selection.legacy_key:
            check_history(Binding.from_row(before) if before and before["enabled"] else None, selection)
            legacy, shared = selection.legacy_key, selection.legacy_shared
        cur.execute("SELECT profiles FROM mcp_oauth_resources WHERE resource_id=%s FOR SHARE", (key,))
        resource = cur.fetchone()
        if not resource:
            raise ValueError("Unknown resource.")
        profiles = json.loads(resource["profiles"] or "[]")
        if profiles and not selection and before and not before["enabled"]:
            raise ValueError("Explicitly select a profile to reactivate this link.")
        if profile and profile not in profiles:
            raise ValueError("Select a profile supported by this resource.")
        if profiles and not profile and not (before and before["enabled"] and not before["profile"]):
            raise ValueError("A profile is required for this resource.")
        if legacy:
            cur.execute("SELECT client_id,legacy_shared FROM mcp_oauth_bindings "
                        "WHERE resource_id=%s AND legacy_key=%s AND client_id<>%s FOR UPDATE",
                        (key, legacy, client_id))
            if any(not shared or not r["legacy_shared"] for r in cur.fetchall()):
                raise ValueError("A shared restriction must be declared for every historical owner.")
        if not before:
            cur.execute("INSERT INTO mcp_oauth_bindings "
                        "(binding_id,client_id,resource_id,profile,legacy_key,legacy_shared) "
                        "VALUES (%s,%s,%s,%s,%s,%s)", (new_id(), client_id, key, profile, legacy, shared))
        elif (not before["enabled"] or (before["profile"], before["legacy_key"], bool(before["legacy_shared"]))
              != (profile, legacy, shared)):
            cur.execute("UPDATE mcp_oauth_bindings SET enabled=TRUE,profile=%s,legacy_key=%s,"
                        "legacy_shared=%s,revision=revision+1 WHERE binding_id=%s",
                        (profile, legacy, shared, before["binding_id"]))
        else:
            continue
        changes.append(key)
    return changes
