# Stripe billing troubleshooting

Symptom, cause, and fix. Share only key names, statuses, counts, and opaque refs in tickets;
never paste Stripe keys, webhook secrets, signatures, the S2S bearer, or request bodies.

## S2S calls

### Every S2S call returns 401

The route answers `401` `Unauthorized.` until all of these hold:

- `BILLING_ENABLED` is on;
- `BILLING_S2S_BEARER_TOKEN` and `BILLING_ID_HMAC_SECRET` are set;
- the caller sends `Authorization: Bearer <BILLING_S2S_BEARER_TOKEN>` exactly. A user access
  token, a cookie, or an API key is never accepted.

Fix the missing setting or the caller's token, then reload the app.

### An S2S call returns 400

The request failed schema validation before the bearer was checked. Common causes: missing
`project_hash`; an unknown body field; `provider` other than `stripe`; `quantity` outside
1-10000; a `plan_code`, `tier_code`, `tier_name`, `credit_product_code`, or `client_intent_ref`
that contains a Stripe-id-shaped token such as `sub_basic` or `in_app`. Rename such codes in
the catalog.

### S2S calls return 500

- A billing setting fails to parse: a retention value above its cap (`90` or `30`) or a
  non-integer billing number breaks every S2S route; `STRIPE_ALLOWED_WEBHOOK_EVENTS` listing an
  event outside the handled 9 breaks Checkout, Portal, and the webhooks. `/system/health` shows
  the failing component `not_ready` with an `error`.

### Checkout or Portal returns 503

- `BILLING_RETURN_URL_ALLOWLIST` is empty. An
  empty allowlist allows no return URL, so every Checkout and Portal request is refused. Set the
  consuming apps' origins and reload.
- `BILLING_ENABLED` is off. It is the only server switch: a group's own `checkout_enabled` or
  `portal_enabled` decides the rest, and a group with it off answers `422`, not `503`.
  `GET /admin/billing/{group_hash}` lists what is missing under `readiness.missing`.
- Checkout only: the group's credentials cannot be decrypted (the key id they were saved under is
  neither the active key id nor in `BILLING_PROVIDER_REF_DECRYPTION_KEYS_JSON`); the lookup key
  matches no active price in the group's Stripe account; or `BILLING_PROVIDER_REF_ENCRYPTION_KEY`
  or its id is missing when the user's first customer is created.
- Portal only: the portal configuration in Stripe was changed and now allows subscription
  updates, or no longer allows cancellation or payment-method updates.
- Stripe was unreachable or rejected the call. A Stripe error with its own status (such as `401`
  for a revoked key) is returned with that status.

### Checkout or Portal returns 422

Read `GET /admin/billing/{group_hash}` first; most causes show in `readiness.missing`.

- The project is not attached to a billing group, or the group is `suspended` or `archived`.
- The group's credentials are not `active`, or `checkout_enabled` (`portal_enabled`) is off.
  Suspending a group turns every capability off, and reactivating does not turn them back on.
- The user has no access to the project; the route cannot tell this apart from a missing group.
- Checkout: `plan_code` and `tier_code` missing for `subscription`, or `credit_product_code`
  missing for `credit_purchase`.
- A return URL's origin is not in `BILLING_RETURN_URL_ALLOWLIST` (compare scheme, host, and
  port).
- The `Idempotency-Key` (or `client_intent_ref`) has a character outside `A-Z a-z 0-9 . _ : -`
  or more than 128 characters.
- Portal: the user has never started a Checkout in this group, so there is no Stripe customer;
  the group has no portal configuration id; or its credentials cannot be decrypted.

### Checkout returns 409

Read `error_code` in the body.

- No `error_code`: the idempotency key was already used with a different body. Any change
  counts, including the return URLs and `client_intent_ref`. Send a new key for a new intent;
  resend the identical body to get the stored response.
- `error_code` `EXT_8216`: the user already has a subscription in the billing group (status
  `trialing`, `active`, `past_due`, `unpaid`, or `paused`) and
  `BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION` is on. A new key does not help. Send the user
  to the Portal; a new subscription can start once the status read returns `canceled`
  ([change plan](scenarios.md#change-plan)). If the user has no subscription in Stripe, the
  stored status is wrong: [request a resync](usage.md#queue-a-resync).

### Status read returns free for a paying user

Compare with the `plan` from `/auth/validate` for the same user and project; both read the same
stored fact.

- Both show `free` (or `pending`): no fact for the paid subscription was written. See
  [subscription does not reach its Stripe status](#subscription-does-not-reach-its-stripe-status),
  then [request a resync](usage.md#queue-a-resync).
- Both show `incomplete` for a user who pays: a subscription whose first payment failed
  still holds the user's only subscription slot, so the one they pay for cannot be stored.
  If the unpaid one is less than a day old, Stripe has not ended it yet: the paid one is
  stored when it ends ([reference](reference.md#after-a-subscription-ends)). If it is
  older, it was stored before `incomplete_expired` was read as `canceled`: run the
  [repair](../../RUNBOOKS/stripe-billing.md#subscriptions-stuck-in-incomplete).
- Both show `canceled` for a user who pays: the subscription that held the slot has ended
  and the job that stores the paid one has not run. Look for it in `billing_sync_jobs`
  (`job_type` `webhook_resync`, reason `subscription_ended`); if there is none, or it ended
  `failed`, [request a resync](usage.md#queue-a-resync).
- Only the S2S read shows `free`: the server runs a build from before customer refs `bcust-...`
  and `bcustref-...` were accepted by the response model; deploy the current code.
- Both show `none` or `free` and the user never paid: expected.

### Catalog read returns empty lists

- The project is not attached to a group, or was detached.
- No item is both `active` and `provisioning_status` `active`: items saved while provisioning
  was not allowed stay `pending`, failed provisioning leaves `failed`, archived items are hidden.
- `item_type` is misspelled; only `subscription_plan` and `credit_package` match.
- The database call failed; the route returns empty lists instead of an error.

### Values come back as `***FILTERED***`

The S2S redaction step masks Stripe-id-shaped tokens, Stripe secrets, and 64-character hex
tokens outside `user_hash`, `project_hash`, and `billing_group_hash` (which come back
verbatim). Catalog labels, lookup keys, or `features` values starting with `sub_`, `in_`,
`price_`, and the like are masked; rename them. `features` key names are never masked.

### Purchase read returns 404

- Stripe has not delivered `checkout.session.completed` yet, or the webhook failed (check the
  endpoint's deliveries in Stripe).
- `project_hash` is not the project the purchase was made in, or `user_hash` is another user's.
- The purchase was paid in a group whose webhook is not configured, so nothing was recorded.

### Resync never changes anything

- `status` `disabled`: the project's billing group has `sync_enabled` off, or the project has
  no billing group. Turn the group's sync on ([capabilities](reference.md#capabilities)).
- Nothing processes jobs: `src/workers/billing_sync_worker.py` is not running, or
  `BILLING_ENABLED` is off (worker heartbeat reason `billing_disabled`). Check `billing_sync` in
  health.
- The job stays `pending`: the group's `sync_enabled` is now off, so the worker does not claim
  it. It waits, attempts untouched, and runs once the group's sync is turned on; no new resync
  is needed.
- The job is in `retry` with `last_error_redacted` `group_sync_disabled`: the group's
  `sync_enabled` was turned off after the worker claimed the job, or the worker could not read
  the group (heartbeat status `disabled`, same reason). It ran nothing and is due again after
  5 minutes; it runs once the group's sync is on and the group can be read.
- The job failed with `last_error_redacted` `billing_group_missing`: it has no billing group,
  for example because its group was deleted, so it can never run. Request a new resync; it is
  queued for the project's current billing group.
- The job completed with `last_error_redacted` `no_provider_refs`: the user has no Stripe
  customer in the project's billing group (never started a Checkout there), so there is
  nothing to fetch. `no_provider_subscription`: the customer has no subscription in Stripe.
- The job failed with `missing_local_customer` or `missing_local_scope`: the worker could not
  read the job's local context. Usually `schemas/stored_procedures/17_billing_provider_facts.sql`
  was not re-applied after upgrading, so `sp_billing_get_sync_context` and
  `sp_billing_resolve_event_scope` are missing ([runbook](../../RUNBOOKS/stripe-billing.md#repairing-facts-recorded-before-the-webhook-fixes)).
- The job failed with `provider_object_owned_by_another_user`: the Stripe subscription is
  already recorded for a different user. Investigate before changing anything.
- The job is in `retry` with `fact_write_failed`: the database write failed; the worker retries
  with backoff.
- The job completed with `last_error_redacted` `stale_observation_discarded`: a read of the
  same subscription that started later was already stored, so this one changed nothing. The
  stored state is the newer one.

### An S2S call returns 429

A fixed-window limit was hit ([rate limits](reference.md#rate-limits)); wait for `Retry-After`.
Checkout counts per `client_intent_ref` as well, and resync per `reason`. If Redis is down, no
limit is applied.

## Webhooks

### Stripe shows 503 from the endpoint

Nothing is processed; Stripe retries.

- `BILLING_ENABLED` is off, or `BILLING_ID_HMAC_SECRET` is empty.
- Path-scoped route: the group hash in the URL is wrong, the group is not `active`,
  `webhooks_enabled` is off, its credentials are not `active`, or it has no webhook secret (or
  the secret cannot be decrypted). These look identical from outside; check the group with
  `GET /admin/billing/{group_hash}`.
- The database could not be read to check who the event belongs to.
- An earlier delivery of the same event is still being processed. This clears by itself: the
  earlier delivery finishes, or its 10-minute lease ends and the next retry is processed. A
  `503` that repeats for the same event for more than 10 minutes means its deliveries die
  before recording an outcome; check the API logs for that event type.

### Stripe shows 500 from the endpoint

The event was verified but not applied; Stripe retries, and the retry is processed.

- The delivery could not be recorded in `billing_webhook_deliveries`.
- A purchase fact could not be written. No sync job can create a purchase, so the event has
  to be delivered again.
- A subscription could not be read from Stripe or written, and the sync job that would repair
  it could not be queued either. No job is queued while the group's `sync_enabled` is off, so
  with it off every such event answers `500`. Turn it on together with `webhooks_enabled`.
- The classifier raised on a purchase event, or processing failed unexpectedly.

These usually mean the database was unavailable. If the `500` repeats while the database is
healthy, [read the delivery's outcome](#webhooks-return-200-but-facts-do-not-change):
`subscription_read_failed` points at Stripe or at the group's key
([the webhook cannot read from Stripe](#the-webhook-cannot-read-subscriptions-from-stripe)).

### Stripe shows 401 from the endpoint

- The signing secret stored for the group is not the endpoint's current secret. Save the
  endpoint's secret as `webhook_secret` ([usage](usage.md#connect-the-stripe-webhook)).
- A proxy changed the body (re-encoding, reformatting). The signature covers the exact bytes.
- The server clock is more than `STRIPE_WEBHOOK_SIGNATURE_TOLERANCE_SECONDS` off.
- The Stripe endpoint uses an API version other than `2026-05-27.dahlia`; every event is
  rejected. Change the endpoint's API version in Stripe.
- Give each account its group-scoped URL and store its own signing secret.

Repeated failures from one IP turn into `429` for the rest of the window.

### Webhooks return 200 but facts do not change

Read the `status` in the response body that Stripe shows for the delivery:

- `ignored_noop`: the event type is not one of the 9 handled types, or not listed in
  `STRIPE_ALLOWED_WEBHOOK_EVENTS`; or it is an invoice or a Checkout Session that names no
  subscription.
- `duplicate_replay_accepted`: the same event id was already processed for this group.
- `accepted`: processed; or a subscription could not be read from Stripe or written and a sync
  job was queued; or the event was acknowledged without writing. A subscription whose
  metadata has a bare `plan_code` (set outside api.auth) that does not appear in the price's
  lookup key is stored as `unknown` instead of its Stripe status.

A subscription event that was processed stores the state Stripe holds for the subscription at
that moment, not the state in the event. An event that says `active` leaves a canceled
subscription `canceled`; that is the intended result, not a missed write.

To tell the `accepted` cases apart, read the delivery ledger. It stores no Stripe ids, so
filter by group, event type, and time:

```sql
SELECT status,
       JSON_UNQUOTE(JSON_EXTRACT(sanitized_metadata, '$.outcome')) AS outcome,
       event_type, received_at, processed_at
FROM billing_webhook_deliveries
WHERE billing_group_id = '<billing group id>'
  AND received_at >= NOW() - INTERVAL 1 DAY
  AND status NOT IN ('processed', 'replay')
ORDER BY received_at DESC;
```

| `status` | `outcome` | What happened | What to do |
| --- | --- | --- | --- |
| `failed` | `event_scope_unresolved` | No usable `user_hash` and `project_hash` metadata and no stored row matching its Checkout ref or Stripe ids | Nothing if the event belongs to another product on the same Stripe account. Otherwise repair the missing row first (often an earlier event that failed), then resend this one |
| `failed` | `purchase_project_unresolved` | The user was found but no project | Same as above |
| `failed` | `fact_write_rejected`, `customer_write_rejected` | A billing procedure refused the write, usually an ownership conflict such as a second live subscription | A second live subscription is stored by itself when the first one ends ([reference](reference.md#after-a-subscription-ends)); until then the user pays for both, so cancel one of them in Stripe. For any other conflict, fix the conflicting row, then resend the event |
| `failed` | `subscription_not_found_at_provider` | Stripe answered `404` for the event's subscription | Nothing for a test event whose subscription was deleted. If the subscription exists, the group's key belongs to another Stripe account or mode: fix the credentials, then resend the event |
| `failed` | `fact_write_failed`, `classifier_failed`, `processing_error`, `subscription_read_failed`, `subscription_read_disabled`, `customer_unavailable` | Answered `500`; Stripe retries | Nothing while Stripe is still retrying (up to 3 days); afterwards resend the event. For the last three, see [the webhook cannot read from Stripe](#the-webhook-cannot-read-subscriptions-from-stripe) |
| `resync_required` | `subscription_read_failed` | Stripe could not be read in time; a sync job was queued instead | Check the job in `billing_sync_jobs`; if it ended `failed`, resend the event or [request a resync](usage.md#queue-a-resync) |
| `resync_required` | `subscription_read_disabled` | `STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED` is `false`; a sync job was queued instead | Expected while the switch is off; the plan changes when the worker runs the job |
| `resync_required` | `fact_write_failed`, `customer_unavailable`, `classifier_failed` | The database write failed or the classifier raised; a sync job was queued instead | Check the job in `billing_sync_jobs`; if it ended `failed`, resend the event or [request a resync](usage.md#queue-a-resync) |
| `ignored` | `event_type_disabled`, `unsupported_event`, `no_mutation` | Event type not handled or not enabled | To process it, enable the type and resend the event |
| `ignored` | `no_subscription_in_event` | An invoice or Checkout Session that names no subscription | Nothing; there is no subscription to store |
| `received`, `processing` | empty | In flight, or abandoned once older than 10 minutes | An abandoned delivery is processed on the next retry or resend |

Stripe resends an event only during the 15 days after it was created. Every status except
`processed` and `replay` is processed again when the event is delivered again.

### The webhook cannot read subscriptions from Stripe

Deliveries of subscription, invoice, or subscription Checkout events end `resync_required` or
`failed` with outcome `subscription_read_failed`, and the API log has
`Stripe webhook subscription read failed` or `Stripe webhook subscription read exceeded`.

- The server cannot reach `api.stripe.com` (egress rules, DNS, proxy), or Stripe is slow: the
  read is abandoned after 4 seconds.
- The group's secret key was revoked or restricted. A restricted key needs read access to
  Subscriptions. `GET /admin/billing/{group_hash}` shows the credential state; saving the
  credentials again checks the key against Stripe.
- The group's credentials cannot be decrypted (`BILLING_PROVIDER_REF_KEYRING`); see the
  runbook's [decrypt failure](../../RUNBOOKS/stripe-billing.md#decrypt-failure) steps.
- Stripe is rate limiting the account (`429`).

While the cause lasts, each event queues a sync job and the plan changes when the worker runs
it, as long as the group's `sync_enabled` is on; with it off the events answer `500`. If the
server will not be able to reach Stripe for a while, set
`STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED=false` so the webhook stops trying and hands every
subscription event to the worker.

### Subscription does not reach its Stripe status

Each subscription, invoice, and subscription Checkout event stores the state Stripe holds for
the subscription, so one processed event is enough. If the fact is missing, or still shows an
old status (including `pending`, which only rows stored by earlier versions have):

- The Stripe endpoint is not subscribed to `customer.subscription.*` and `invoice.*`, or
  `STRIPE_ALLOWED_WEBHOOK_EVENTS` leaves them out (their deliveries answer `ignored_noop`).
- The deliveries did not end `processed`; [read their outcome](#webhooks-return-200-but-facts-do-not-change).
  Resend them from the Stripe Dashboard (possible for 15 days after the event was created). A
  delivery that did not end `processed` is processed again.
- The subscription was created before Checkout copied its metadata onto subscriptions. Its
  events are then attributed through the user's stored Stripe customer; if that customer row is
  missing too, [request a resync](usage.md#queue-a-resync) or resend the events.

## Admin

### Creating a group returns 503 with `EXT_8200`

The provider registry has no `stripe` row. Run
`scripts/migrations/billing_provider_bootstrap.py --apply` (dry-run first).

### Enabling a capability returns 400

The answer names only the capability. `GET /admin/billing/{group_hash}` names each unmet
prerequisite in `readiness.missing`, for every capability at once; the
[capabilities](reference.md#capabilities) table says which capability each name blocks.
Server settings (`BILLING_ENABLED`, `BILLING_RETURN_URL_ALLOWLIST`) need a config change and
reload; group names need a credential save (`stripe_secret_key`, `stripe_webhook_secret`,
`stripe_portal_configuration_id`), a status change (`billing_group_active`), or a provisioned
catalog item (`active_catalog_price`).

### Saving credentials returns 400

- `secret_key` does not start with `sk_` or `rk_`, `webhook_secret` with `whsec_`, or
  `portal_configuration_id` with `bpc_`.
- Stripe rejected the key, or could not be reached; the save fails closed.
- The portal configuration does not exist in that account or is not restricted (`EXT_8211`).
- `BILLING_PROVIDER_REF_ENCRYPTION_KEY`, its id, or `BILLING_ID_HMAC_SECRET` is missing.
- A stored optional value you omitted cannot be decrypted with the configured keys; send it
  again or send `""` to clear it.

### A catalog item is pending or failed

- `pending`: provisioning was not allowed when the item was created (`BILLING_ENABLED` off, or
  the group lacked `provisioning_enabled` or `active` credentials). Allow provisioning, then send
  the item's `amount_cents` again with `PUT .../catalog/{item_hash}`.
- `failed`: read `provisioning_error`. Common causes are a missing `amount_cents` or `currency`,
  missing encryption keys, another active item with the same `plan_code`, or a Stripe error.

### An admin user gets 403 on a group

Admin users manage only groups whose every attached project they administer, or empty groups
they created. A group shared with another admin's project is out of scope; a root user must
manage it. Consumer users get `403` whatever their permissions.

### Deleting a group returns 409

A subscription in the group is `trialing`, `active`, `past_due`, `unpaid`, or `paused`. Suspend
the group instead (`PUT /admin/billing/{group_hash}` with `status=suspended`).

### Attaching a project returns 409

The project is attached to another group. Detach it there first.

## Health and plan

### Health reports Stripe ready but Checkout returns 503

Stripe readiness does not check Checkout: it covers `BILLING_ENABLED`, the SDK and API
versions, the allowed event types, and counts of group credentials.
`billing.readiness.checkout_ready` is `false` while `BILLING_RETURN_URL_ALLOWLIST` is empty.
For the other causes see [Checkout or Portal returns 503](#checkout-or-portal-returns-503).

### The plan is missing or none

- Missing (`plan` null or absent): the session is not a consumer project session (root, admin,
  platform scope), or the response is `POST /auth/switch-project`, which never carries it.
- `none`: `BILLING_ENABLED` is off, or the project is not attached to an active billing group.
