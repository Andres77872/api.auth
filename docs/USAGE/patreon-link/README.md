# Patreon account linking

A consumer links Patreon once. Any project using the same local account can
read its link and current tier with the holder's session. Each application
decides which benefits it offers. Patreon provides membership data only.
Local login, session plans and billing stay independent.

## Integration for an application

1. Validate the user's session and its project in your backend. Read
   `GET /auth/patreon/link/status` with the same access token. There is no
   user or project selector in the request. The internal bearer is optional
   and reserved for trusted services with global access.
2. If the user chooses to link, send the Patreon e-mail hint and explicit intent.
   A one-time code goes to the address returned for the matching member of a
   configured creator campaign. The response is neutral even when no match exists.
3. Offer manual code entry or an allowlisted return page. Clear the token from
   the URL, check the account and wait for explicit confirmation. The same user
   can confirm from another project after recent authentication. A `202` does
   not establish the link. A `200 linked` can still have a pending level.
4. Re-read the status for each benefit decision. An active tier must match the
   current link, an accepted code and a valid freshness window. A `503` means
   the link could not be determined. Do not treat it as a removal.
5. Warn the user that unlinking affects every project and cancels outstanding
   codes. It leaves the Patreon subscription and local sessions unchanged.

The updated Python SDK can validate the configured project and retrieve the
holder's status in one method. This method makes two HTTP calls.

```python
status = await auth.get_project_patreon_status(access_token)
linked = status.is_linked
reported_tier = status.entitlement.tier_code
eligible_tier = status.eligible_tier({"silver", "gold"})
```

Set `MagicAuthConfig.project_hash` from the backend's trusted configuration.
If the backend already validated this session and project for the request,
use `get_patreon_link_status(access_token)` directly. The lower-level
response's `is_linked` can be `None` when evidence is incomplete. For
`request_patreon_link`, the optional `public_base_url` selects an approved
origin for one request. An operator's fixed base takes precedence.

## Key concepts

| Concept | What it is |
| --- | --- |
| Link | A `user_external_accounts` row with `provider = 'patreon'`, keyed on an HMAC of the Patreon user id. One active Patreon link per local user and per Patreon account. |
| Email-loop proof | A single-use `<lookup_id>.<secret>` token e-mailed only to the e-mail Patreon returns for the member. Consuming it from the same signed-in user activates the link. |
| Tier map | Configuration that maps `(campaign_id, tier_id)` to an internal `plan_code` and `tier_code` with a priority. It is the only classification authority; the database keeps an HMAC mirror of it. |
| Entitlement | One current normalized projection per user: `status` (`active`, `free`, `pending`, `former`, `revoked`, `stale`), `plan_code`, `tier_code`, `link_status` and freshness timestamps, plus append-only history. |
| Webhook | `POST /webhooks/patreon`, a signed notification that durably requests a fresh read, records an intentional discard or acknowledges a final duplicate. |
| Sync worker | `src/workers/patreon_sync_worker.py`: scheduled full sweeps, the resync queue, retention and creator-token refresh. The source of truth. |
| S2S contract | `GET /internal/users/{user_hash}/entitlements`, authenticated with a dedicated bearer, never with user sessions. |

## Route families

| Family | Routes | Caller and authentication |
| --- | --- | --- |
| Link lifecycle | `POST /auth/patreon/link/request`, `POST /auth/patreon/link/confirm`, `GET /auth/patreon/link/status`, `DELETE /auth/patreon/link` | Signed-in user (`Authorization: Bearer` or the `access_token` cookie); request, confirm and unlink also need recent authentication |
| Webhook | `POST /webhooks/patreon` | Patreon; `X-Patreon-Signature` over the raw body |
| Server-to-server | `GET /internal/users/{user_hash}/entitlements`, `POST /internal/users/{user_hash}/entitlements/patreon/resync` | Companion service; `Authorization: Bearer <PATREON_S2S_BEARER_TOKEN>` |
| Operator dashboard | `/admin/patreon/*` (8 routes) | Root users only |

Everything is off by default. Six switches (`PATREON_LINKING_ENABLED`,
`PATREON_WEBHOOKS_ENABLED`, `PATREON_SYNC_ENABLED`, `PATREON_S2S_ENTITLEMENT_ENABLED`,
`PATREON_CREATOR_TOKEN_REFRESH_ENABLED`, `PATREON_RAW_PAYLOAD_CAPTURE_ENABLED`) enable the
parts independently; see [Feature switches](reference.md#feature-switches).

## Rules and caveats

- **No login, ever.** There is no `/auth/patreon/login`, `/auth/patreon/authorize`,
  `/auth/patreon/callback` or `/auth/patreon/token`, and none may be added under another
  name. Patreon data never reaches JWT claims, Redis session payloads, refresh-token
  state, cookies, login/register/switch-project responses or `/auth/validate`. A static
  test (`tests/static/test_patreon_no_login_static.py`) guards the source.
- **Consumers only.** Root and admin accounts get the neutral answer and nothing is sent.
- **The hint is required and must be the Patreon e-mail.** `patreon_email_hint` only
  selects the member in the configured campaigns; ownership is proven by the e-mailed
  proof, which is always sent to the e-mail Patreon returns. E-mail equality never links
  anything by itself, and a hidden or empty Patreon e-mail blocks linking.
- **Neutral answers.** The link routes answer the same body whatever happened (no member,
  hidden e-mail, conflict, feature off, provider error), so membership is never revealed.
- **One link at a time.** A user with an active Patreon link must unlink before linking
  again; a Patreon account linked to another user cannot be linked, and its owner is
  never disclosed.
- **Unlinking does not touch sessions.** It sets the entitlement to `free` and keeps all
  history.
- **The link and the tier have different lifetimes.** A verified free membership
  can be `linked/free`. A former member can stay `linked/former`. With multiple
  campaigns the first result is `linked/pending` until the worker selects the
  highest-priority known tier across campaigns.
- **A webhook schedules a fresh read.** Even a complete notification can arrive
  out of order. A valid change can move an active tier to `pending` immediately.
  The worker publishes the verified result. With the worker stopped, a queued
  change can stay pending and older active levels expire at their deadline.
- **Monitor coverage separately from process health.** The root dashboard shows
  `reconciliation.last_complete_at` for the last successful full sweep and
  `sync_queue.oldest_ready_age_seconds` for eligible work. A heartbeat alone
  cannot establish that memberships have been checked.

- **Freshness is checked at read time.** An active level becomes `stale` at
  `stale_after`. A historical tier code can remain visible in `pending` or
  `stale` and must not authorize a new grant.
- **No `EXT_81xx` code reaches a client today.** Patreon routes answer with neutral bodies
  and platform codes; see [Error codes](reference.md#error-codes).

## In this suite

| Document | Purpose |
| --- | --- |
| [README.md](README.md) | Concepts, route families and rules (this page). |
| [request-flow.md](request-flow.md) | What each link, webhook, sync, S2S and admin request does, step by step. |
| [scenarios.md](scenarios.md) | End-to-end cases: first link, hidden e-mail, conflicts, relink, unknown tier, outages, rollback. |
| [architecture.md](architecture.md) | Components, data model, classification rules, data classification and design decisions. |
| [reference.md](reference.md) | Settings, route contracts, response fields, statuses, activity codes, schema, retention. |
| [troubleshooting.md](troubleshooting.md) | Symptom, cause and fix, with the health fields to read. |

## Related

- [Patreon runbook](../../RUNBOOKS/patreon-link.md) — setup, webhook registration, token
  rotation, incident response and rollback.
- [OAuth](../oauth/README.md) — sign-in with external providers. Patreon is listed in the
  OAuth provider catalog as link-only and can never be enabled for sign-in there.
- [Error reference](../errors.md) — lists the `EXT_81xx` family, defined but not returned.
