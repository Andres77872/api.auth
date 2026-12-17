# Patreon link architecture

`api.auth` stays the only identity and session authority and adds Patreon as a
server-owned entitlement source: link, prove, classify, sync, and expose a normalized
entitlement to the session holder and trusted servers. Patreon never authenticates anyone.

## Design decisions

| Decision | Why |
| --- | --- |
| `api.auth` owns link authority, proofs, webhook verification, sync, snapshots and classification | It already owns external-account identity, audit, redaction, the e-mail outbox and the session boundary. Splitting provider secrets or link authority into the companion would create two sources of truth. |
| Entitlement and link only, never login | Sessions, refresh tokens, cookies and `/auth/validate` stay free of Patreon-derived fields; no Patreon proof, webhook or read can create a session. |
| Link authority is an HMAC of the Patreon user id, not the e-mail | Patreon e-mail is mutable and can be hidden. Raw ids stay server-side. |
| Ownership is proven by an e-mail-loop token | The creator API returns the member's e-mail to the creator; a one-time token sent only there proves the user controls it. A hidden or empty e-mail blocks linking rather than falling back to anything weaker. |
| Campaign-scoped tier map with priorities | Classification must handle several campaigns and several tiers deterministically instead of hard-coding one campaign. |
| Webhooks request reconciliation against the creator API | Patreon webhooks can be partial, retried, duplicated or out of order and carry no delivery id or event time. Full reads correct them. |
| Applications read the holder route with a session. Trusted servers may use S2S. | Entitlements change after sign-in. A dedicated read keeps the authorization decision current. |
| Allow-listed DTOs | A response model can only serialize fields on its allow-list; a forbidden field name fails at start-up. |

## Components

```text
                        ┌───────────────────────────────┐
                        │            Patreon            │
                        │ creator API + signed webhooks │
                        └───────┬───────────────▲───────┘
              signed member     │               │ creator API reads
              events            │               │ (creator token)
┌─────────────┐  link/status/   ▼               │
│ Browser/SPA │  unlink  ┌──────────────────────┴──────────────────────┐
│ signed-in   │─────────▶│ api.auth                                    │
│ consumer    │          │  auth_patreon routes   (link lifecycle)     │
└─────────────┘          │  patreon_webhooks      (job queue)          │
                         │  internal_patreon      (S2S read, resync)   │
┌─────────────┐  proof   │  admin_patreon         (root dashboard)     │
│ Member      │◀─────────│  e-mail outbox + worker (proof delivery)    │
│ mailbox     │          │  patreon_sync_worker   (sweeps, queue,      │
└─────────────┘          │                         retention, token)   │
                         └──────────────────────┬──────────────────────┘
                                                │ normalized S2S only
                                                ▼
                                   ┌─────────────────────────┐
                                   │ Companion service       │
                                   │ (membership projection) │
                                   └─────────────────────────┘
```

| Owner | Responsibilities |
| --- | --- |
| `api.auth` | Link lifecycle, provider identity HMACs, proofs, webhook verification, creator API sync, tier classification, snapshots and history, retention, redaction, health, the S2S contract. |
| Patreon | Membership data and signed webhooks. Never trusted for login. |
| Companion service | Calls the S2S read and projects normalized fields in its own product. It holds no provider secrets and no raw Patreon data. |
| Browser | Starts link, status and unlink calls with the user's session and receives only normalized status. |

## Link and proof

1. A signed-in, recently authenticated consumer sends the e-mail of their Patreon account
   as a hint.
2. `api.auth` pages through the members of every configured campaign with the creator
   token and selects the member whose Patreon e-mail equals the hint. The hint only
   selects; it proves nothing.
3. If the member's e-mail is present, a proof is created and e-mailed to that address
   through the transactional e-mail outbox.
4. The same local user confirms in a recently authenticated session of any
   project. A single transaction consumes the proof, checks ownership, creates
   the link, publishes a pending level and records a recovery job.
5. With one campaign the API can classify after commit. With several campaigns
   it leaves the full decision to the durable job. The writer rechecks the
   account and the observation version captured before network I/O. Unlinking
   invalidates outstanding proofs, jobs and memberships across projects.

Proof tokens are `<lookup_id>.<secret>` (a 12-character lookup id and a 256-bit random
secret), stored only as an HMAC under
`PATREON_PROOF_TOKEN_PEPPER`, purpose-scoped, bound to the requesting user, valid for
`PATREON_PROOF_TOKEN_TTL_SECONDS`, blocked after 8 wrong secrets, and never echoed in
responses, logs or activity. The proof e-mail uses the `patreon_link_proof` template.

## Classification

One account has one current projection. The worker captures the linked account,
member references and observation version before fetching any campaign. It reads
the full set of configured campaigns even for a targeted refresh. Only matching
members contribute compact evidence. It never selects a winner from a partial
set of pages.

1. Only `active_patron` or `active` can grant a mapped tier. Among eligible
   entries choose the maximum priority, then plan code, tier code, name,
   next renewal value and stable campaign key. Use the winning member for
   the current projection. An unknown tier grants nothing by itself.
2. If the highest tier disappears, another eligible membership can take its
   place immediately. If only unmapped paid tiers remain, publish `pending` or
   `stale`. Preserve historical information without extending its validity.
3. A null patron status with an explicitly zero entitlement and zero-cost tier
   resources represents a free membership. A missing status, incomplete
   relationships or contradictory paid access aborts the read. A conclusive
   former or declined membership, or a verified absence, produces `former` and
   plan `free` when no other eligible membership remains.
4. Store all evidence for that owner, transitions and the current result in one
   transaction. Reject an obsolete account, version or job claim. Do not hold
   database locks over network I/O. The holder, S2S, root and metrics all use
   the effective projection at the current UTC time.

## Webhook delivery and reconciliation

Verify HMAC-MD5 on the original bytes before parsing. One MySQL transaction
reserves the delivery hash, resolves the account, advances its observation
version and queues or merges work. An active tier becomes `pending` while the
worker verifies the change. A known unlinked subject or unsupported event is
recorded as ignored. Unresolved member-only notifications can request a sweep.
Several linked members changing together share the campaign read.

A final duplicate needs no more work. An interrupted or failed receipt can be
processed again. A `500` requests redelivery if the transaction could not be
confirmed. `200` does not establish that a new tier has already been published.

A Redis scheduling key and a unique active job key coordinate replicas. Due
full sweeps get priority over continuous targeted work. Worker identity,
claim version and the unexpired MySQL lease protect renewal, publication and
completion. A fresh request during a running job can schedule one more pass.
Redis also coordinates the creator API budgets, refresh lock and retry pauses.

## S2S boundary

```text
Companion ── GET /internal/users/{user_hash}/entitlements
             Authorization: Bearer <PATREON_S2S_BEARER_TOKEN>
                  │ constant-time bearer check; cookies and user tokens ignored
                  ▼
             effective account state ──▶ allow-listed DTO ──▶ companion projection
```

The companion learns `user_hash` from its own session validation and asks for that user's
entitlement. A wrong bearer learns nothing: unauthorized reads answer `401` without
revealing whether the user, the link or the entitlement exists, and authorized reads for
users without data answer the free projection.

## Data classification

| Class | Contents | May reach |
| --- | --- | --- |
| Server-only | Raw Patreon ids, raw or masked Patreon e-mail, creator and refresh tokens, client and webhook secrets, the S2S bearer, peppers and keys, signatures, payloads, proof secrets and hashes, id hashes and fingerprints, delivery and body hashes, sync-job internals, audit rows | Nothing outside `api.auth` |
| S2S-safe | `external_source`, `status`, `plan_code`, `tier_code`, `tier_name`, `link_status`, `next_renewal_at`, `grace_period_until`, `last_synced_at`, `stale_after`, `classification_version`, `contract_version` | The companion service |
| Browser-safe | `link_status` and the same entitlement fields, for the user's own account | The signed-in user |

The full forbidden-field list is in the
[reference](reference.md#forbidden-browser-visible-fields).

## Persistence

```text
user_external_accounts (provider='patreon')   link authority, HMAC of the Patreon user id
patreon_link_proofs                           hash-only proofs, expiry, attempts
patreon_campaigns + patreon_tier_map          HMAC mirror of the configured tier map
patreon_memberships                           member per campaign, HMAC ids
patreon_member_snapshots (+ _history)         append-only observations
patreon_entitlements_current                  versioned level for the current account
v_patreon_effective_entitlements              shared status, expiry, catalog and membership checks
patreon_entitlement_history                   every transition, including unlink
patreon_webhook_deliveries                    idempotency ledger
patreon_sync_jobs                             resync queue
patreon_provider_token_state                  global, encrypted creator token
patreon_raw_payload_quarantine                optional encrypted API pages
```

Rollback disables behavior through the switches, ingress and the worker; it never deletes
link, snapshot, entitlement, webhook or audit history.

## Module map

| Area | Code |
| --- | --- |
| Link request, confirm, status, unlink | `src/routes/auth_patreon.py` |
| Webhook receiver | `src/routes/patreon_webhooks.py` |
| S2S read and resync | `src/routes/internal_patreon.py` |
| Root dashboard | `src/routes/admin_patreon.py` |
| Configuration and readiness | `src/Util/patreon/config.py` |
| HMACs, proofs, signatures, S2S bearer | `src/Util/patreon/security.py` |
| Creator API and validated pages | `src/Util/patreon/client.py`, `src/Util/patreon/documents.py` |
| Shared provider budgets and rotation lock | `src/Util/patreon/outbound.py` |
| Reconciliation and progress | `src/Util/patreon/reconciliation.py`, `src/Util/patreon/progress.py` |
| Classification | `src/Util/patreon/classifier.py` |
| Tier-map mirror | `src/Util/patreon/catalog.py` |
| Sync helpers and job queue | `src/Util/patreon/sync.py` |
| Rate limits | `src/Util/patreon/rate_limit.py` |
| Database wrappers | `src/Util/db/db_patreon.py` |
| Sync worker | `src/workers/patreon_sync_worker.py`, started by `scripts/run_patreon_worker.sh` |
| Response allow-lists | `src/Util/Models.py` |

## Current limitations

- One creator credential family and tier map serve the installation. Each
  project decides how to use a tier. There is no project-specific benefit,
  creator selection or login in the Patreon routes.
- Targeted updates still read the configured campaigns. Limits on pages, time,
  evidence and provider requests can defer a result. See [operating limits](reference.md#api-sync-and-worker).
- A worker heartbeat reports liveness. `reconciliation.last_complete_at`
  reports successful coverage. Redis loss can erase those signals. MySQL
  retains the claim, account, last observation and history.
- Verifying a local webhook signature cannot establish that the remote
  subscription is registered or reachable. Check that separately.
