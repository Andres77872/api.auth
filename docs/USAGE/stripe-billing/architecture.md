# Stripe billing architecture

How billing is built: the modules, the tables, how secrets and Stripe ids are protected, how
retries are made safe, the design decisions, and the gaps in the current code. The route
contract is in the [reference](reference.md).

## Components

| Area | Module |
| --- | --- |
| Admin routes (groups, credentials, catalog) | `src/routes/admin_billing.py` |
| S2S routes (catalog, status, Checkout, Portal, purchase, resync) | `src/routes/internal_billing.py` |
| Stripe webhook routes | `src/routes/stripe_webhooks.py` |
| Session `plan` projection | `src/Util/session_plan.py` |
| Billing config, flags, readiness, return URLs | `src/Util/billing/config.py` |
| Encryption, HMAC, fingerprints, bearer compare | `src/Util/billing/security.py`, `src/Util/secret_box.py` |
| Idempotency keys and request hashes | `src/Util/billing/idempotency.py` |
| Status normalization and freshness | `src/Util/billing/status.py` |
| Response redaction | `src/Util/billing/redaction.py` |
| Sync job helpers and backoff | `src/Util/billing/sync.py` |
| Stripe config and readiness | `src/Util/stripe/config.py` |
| Stripe SDK wrapper | `src/Util/stripe/client.py` |
| Per-group account and secrets | `src/Util/stripe/account.py` |
| Credential validation | `src/Util/stripe/credentials.py` |
| Checkout and Portal sessions | `src/Util/stripe/checkout.py`, `src/Util/stripe/portal.py` |
| Catalog provisioning, reconcile, import | `src/Util/stripe/provisioning.py`, `src/Util/stripe/catalog_sync.py` |
| Webhook verification and classification | `src/Util/stripe/webhooks.py`, `src/Util/stripe/classifier.py` |
| Source-of-truth reads | `src/Util/stripe/sync.py` |
| Rate limits | `src/Util/stripe/rate_limit.py` |
| Stored-procedure wrappers | `src/Util/db/db_billing.py` |
| Sync worker | `src/workers/billing_sync_worker.py` |
| Request and response models | `src/Util/Models.py` |
| Schema | `schemas/tables/12_billing_provider_facts.sql`, `schemas/stored_procedures/17_billing_provider_facts.sql`, `schemas/stored_procedures/18_billing_groups.sql`, `schemas/triggers/07_billing_provider_facts_triggers.sql` |
| Bootstrap | `scripts/migrations/billing_provider_bootstrap.py`, `scripts/migrations/billing_group_bootstrap.py` |

```text
Consuming service ── S2S bearer ──> internal_billing ──┐
Admin UI ── access token ──> admin_billing ────────────┼──> db_billing ──> MySQL billing_* tables
Stripe ── signed webhook ──> stripe_webhooks ──────────┘
   ^                                   │
   └── per-group Stripe client <───────┴── internal_billing, admin_billing, sync worker
Consumer login / validate ──> session_plan ──> sp_billing_get_session_plan
```

## Data model

Fifteen `billing_*` tables and the `v_user_billing_group_access` view.

| Table | Holds | Key |
| --- | --- | --- |
| `billing_providers` | Provider registry (`stripe`), seeded by the bootstrap script | Provider code |
| `billing_groups` | Group, status, capabilities, encrypted credentials, catalog sync status | `billing_group_hash`; a webhook secret HMAC is unique per provider |
| `billing_group_projects` | Project to group mapping, `active` or `removed` | One row per project |
| `billing_catalog_items` | Plans and packages, encrypted Stripe Product and Price ids, `features`, `metadata` | `catalog_item_hash`; one active item per plan code in a group |
| `billing_customers` | Encrypted Stripe customer id | One active customer per user, group, provider; `customer_ref` |
| `billing_checkout_intents` | Checkout requests with key HMAC, request hash, stored response | `checkout_ref`; one active key per scope |
| `billing_subscriptions` | Encrypted Stripe subscription id and its latest status | `subscription_ref`; one active per user, group, provider |
| `billing_subscription_snapshots` | Each observation of a subscription | Subscription and payload hash |
| `billing_entitlements_current` | The current subscription fact read by S2S and the plan | User, group, provider |
| `billing_entitlement_history` | Every subscription transition | Append-only |
| `billing_purchase_events` | Current one-time purchase fact with encrypted payment ids | `purchase_ref` |
| `billing_purchase_history` | Every purchase transition | Append-only |
| `billing_webhook_deliveries` | Delivery ledger: event id HMAC, body SHA-256, status | Provider, group, event id HMAC |
| `billing_sync_jobs` | Resync queue with leases and backoff | Active dedupe HMAC |
| `billing_raw_payload_quarantine` | Encrypted raw evidence; nothing writes to it today | Provider and payload hash |

Subscriptions and customers are scoped to the billing group, so one subscription covers every
project in the group. Purchases keep both the project and the group, and the purchase read
matches on the project.

Database triggers keep the invariants the routes rely on: group hash and provider cannot
change, `active` credentials need a secret-key ciphertext and key id, and all five capability
flags are forced off while the group or its credentials are not `active`.

## Secrets and Stripe ids

- Stripe ids (customer, subscription, Price, Product, payment intent, charge, Checkout Session)
  and group credentials are stored as Fernet ciphertext with the key id that encrypted them.
  Decryption happens in memory for one request; decrypted secrets are not cached.
- Each Stripe id also gets an HMAC-SHA256 with `BILLING_ID_HMAC_SECRET` over provider, kind, and
  id. The HMAC supports uniqueness and joins; its first 12 hex characters are the fingerprint
  that admin responses show (`provider_price_fingerprint`, `secret_key_fingerprint`).
- Consumers only ever see opaque refs (`bcust-`, `bco-`, `bsub-`, `bpur-`, `bpo-`); responses
  are also passed through the [redaction step](reference.md#response-redaction).
- Server-only lookups match a Stripe id to a stored row by its HMAC (webhook attribution, and
  the sync worker labelling a fetched subscription), so no Stripe id is ever stored or
  compared in clear.
- New writes use `BILLING_PROVIDER_REF_ENCRYPTION_KEY`; older ciphertext is read with the key
  named by its key id from `BILLING_PROVIDER_REF_DECRYPTION_KEYS_JSON`. A missing key fails the
  operation closed. The repository ships no bulk re-encryption job; saving credentials
  re-encrypts that group's kept values. Procedure:
  [runbook](../../RUNBOOKS/stripe-billing.md#key-rotation).
- Changing `BILLING_ID_HMAC_SECRET` changes every HMAC, which breaks webhook dedupe, idempotency,
  and ref matching for existing rows.
- `src/Util/secret_box.py` is the shared cipher; OAuth uses it with its own keys.

## Per-group Stripe accounts

Each group has its own Stripe account. Every Stripe call (Checkout, Portal, provisioning,
reconcile, import, worker reads) builds a client from that group's decrypted secret key and
`STRIPE_API_VERSION`. Webhook URLs select exactly one group and its stored signing secret.

## Idempotency and deduplication

| Layer | Mechanism |
| --- | --- |
| Checkout | In-process cache plus `billing_checkout_intents`: HMAC of the scoped key, SHA-256 of the canonical body, stored safe response |
| Portal | In-process cache only |
| Stripe API | Idempotency keys derived from internal refs and the operation name; price rotations add a nonce so repricing twice within Stripe's 24-hour key window works |
| Webhooks | `billing_webhook_deliveries` keyed by group and event id HMAC. Only a `processed` delivery is final; see [webhook processing](#webhook-processing) |
| Sync jobs | Unique active dedupe HMAC per job scope |

The in-process caches are per server process. With several workers or replicas, only the
database layers deduplicate.

## Webhook processing

Verification runs on the exact raw bytes before any parsing. Every verified event is written to
the delivery ledger before classification, and the ledger decides whether it is processed. The
classifier is
pure (no I/O) and maps only the 9 handled event types (narrowed by
`STRIPE_ALLOWED_WEBHOOK_EVENTS`); everything else is acknowledged without writes. For a
purchase event it gives the purchase status. For a subscription, invoice, or subscription
Checkout event it only says that a subscription changed: the state is
[read from Stripe](#subscription-state-is-read-from-stripe). Checkout puts
the user, project, and `api_auth_*` refs on the Checkout Session and copies them onto the
Subscription or PaymentIntent it creates, so subscription, invoice, and refund events carry
them too. Events without them (disputes, objects created before that copy existed) are
attributed through rows already stored, matched by the Checkout ref or by the HMAC of the
subscription, payment intent, charge, or customer id
([reference](reference.md#attribution)). An event that matches no user writes nothing.
Subscription writes run in one transaction that updates the subscription row, appends a
snapshot, upserts the current fact, and appends history; the user's derived `session_full:*`
validation cache is then dropped so the next validation recomputes the `plan`. The `session:*`
access sessions are kept, so a plan change does not sign the user out.

Each accepted delivery ends by recording its outcome in the ledger
(`sp_billing_webhook_delivery_mark`). The outcome decides what a later delivery of the same
event does:

| Ledger status | Meaning | A later delivery of the same event |
| --- | --- | --- |
| `processed` | Facts written | Acknowledged as a duplicate; the row then reads `replay` |
| `ignored` | Event type not handled or not enabled, or an invoice or Checkout Session that names no subscription | Evaluated again |
| `resync_required` | A subscription could not be read from Stripe or written, and a sync job was queued | Processed again |
| `failed` | Nothing written and nothing queued; the `outcome` key of `sanitized_metadata` says why | Processed again |
| `received`, `processing` | Still being processed (`processing` is a retry) | Answered `503` until the 10-minute lease ends, then processed again |

An event that was not applied is therefore repaired by Stripe's own retry, or by resending it
from the Stripe Dashboard. The lease covers a process that dies after recording the delivery:
its retry is refused for 10 minutes and processed after that.

### Subscription state is read from Stripe

Stripe does not deliver events in order, and an invoice or a Checkout Session does not carry
the state of the subscription behind it. So the webhook stores nothing an event says about a
subscription. For `customer.subscription.*`, `invoice.*`, and `checkout.session.completed` in
`subscription` mode it takes the subscription id from the event, reads that subscription from
Stripe with the billing group's key, and stores what Stripe returns: status,
`cancel_at_period_end`, period end, and trial end. A late `customer.subscription.updated`
cannot bring back a canceled plan, a paid invoice cannot mark a canceled subscription `active`
or drop a scheduled cancellation, and the first invoice of a free trial leaves the
subscription `trialing`.

| Step | Behavior |
| --- | --- |
| Event names no subscription | A one-off invoice, or a Checkout Session without a subscription: nothing is written, the delivery ends `ignored` (`no_subscription_in_event`) |
| Read | One attempt, on a thread pool of 8 reader threads, with a 3-second HTTP timeout and a 4-second limit for the whole step. The event loop keeps serving other requests |
| Stripe has no such subscription (`404`) | Nothing is written; answered `200`, delivery `failed` (`subscription_not_found_at_provider`) |
| Any other read failure, or no answer in time | Nothing is written. A sync job is queued and the event is answered `200` (`resync_required`); if no job can be queued, `500` |
| Write | The webhook and the sync worker store a subscription through the same function, so one Stripe object gives the same row whichever of them read it |

Two reads of one subscription can finish in the opposite order they started. Each write
carries the time its read started, and `sp_billing_subscription_observe` discards a write
whose read started before the `last_synced_at` of the stored row: nothing changes, and the
delivery ends `processed` with outcome `stale_observation_discarded`. Read times have
one-second resolution and come from the application clock, so replicas need synchronized
clocks; two reads started in the same second are both applied, in the order they commit.

While the billing group's `sync_enabled` capability is off, no job is queued for the group and
its queued jobs wait unrun until it is turned back on. A subscription event that cannot be read
or written is then answered `500`, so Stripe retries it.

`STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED=false` stops the webhook from calling Stripe. Every
subscription event is then handed to a sync job (`subscription_read_disabled`), so the plan
changes when the worker runs the job. The event's own content is still not stored.

### Writes running at the same moment

Every write of a customer, subscription, or purchase checks that the rows it touches belong
to the caller. Inside a stored procedure those checks are locking reads: they keep a shared
lock on every row they examine until the transaction ends. Two rules keep one write from
blocking another:

- **A check looks rows up by one indexed key at a time** (the row id, the api.auth ref, the
  Stripe id, the user's live row), so it locks the rows it matches and no others. The
  purchase lookups by Stripe id use `idx_billing_purchase_payment_hmac` and
  `idx_billing_purchase_charge_hmac`. The lookup every webhook delivery starts with
  (`sp_billing_resolve_event_scope`) checks its references the same way.
- **A write locks its own row before it checks.** A subscription write first locks the
  user's current entitlement for the group, then the subscription; a purchase write locks
  the purchase; a customer upsert locks the customer. A second write of the same row waits
  there and runs after the first.

The check that the user can reach the billing group is different. It runs when a Checkout
intent or a new customer is stored, and when a purchase with no Checkout intent of its own is
written, and it reads the view `v_user_billing_group_access`. It is a plain
`SELECT ... INTO` filtered by local variables: only in that form does MySQL apply the filter
inside the view and reach the user's rows by index. It takes no row locks, so it sees the
access that was committed when the write began. Earlier builds read the view inside
`IF EXISTS`, which built it for every user and locked every row of `users` on each Checkout.

Writes for different users therefore do not wait for each other, and two writes of the same
stored row run one after the other. MySQL can still roll one write back to break a deadlock
in the cases listed under [known gaps](#known-gaps). A subscription write that is rolled
back this way is run again, up to 3 attempts, before it counts as failed.

A purchase never moves backwards. `sp_billing_purchase_event_record` discards an observation
that is older than the stored status (a late `paid` after a refund, a repeated
`charge.dispute.created` after the dispute closed) and records it in purchase history with
reason `stale_observation_discarded`. The rule applies to webhook and worker writes alike.

## Sync worker

The worker claims due jobs, reads the job's local context (`sp_billing_get_sync_context`: the
encrypted Stripe ids and the rows they belong to), fetches the object from Stripe with the
group's key, and writes it back through the same function and procedures webhooks use, with
`sync_source` `api_pull` ([request flow](request-flow.md#sync-worker)). A subscription write
carries the time the worker started reading from Stripe; when a newer read is already stored
the job completes with `stale_observation_discarded` and changes nothing. A subscription job
fetches its subscription; a purchase job fetches its charge (or payment intent and its latest
charge). A user-level job, which is what the S2S resync route queues, lists the user's Stripe
customer's subscriptions and writes the current one (live over ended, newest first). A user
with no Stripe customer has nothing to repair and the job completes. The worker claims jobs
while `BILLING_ENABLED` is on, and skips the jobs of billing groups whose `sync_enabled` is
off: they wait, attempts untouched, and run once it is turned back on. A job without a billing
group, for example because its group was deleted, fails with `billing_group_missing`. It runs
the retention purge on its interval either way.

## Retention

| Data | Retention |
| --- | --- |
| Webhook delivery ledger | Deleted after 90 days by `sp_billing_retention_purge` |
| Raw payload quarantine | Ciphertext cleared after at most 30 days; nothing writes it today |
| Subscription and purchase history, snapshots | Kept indefinitely |
| Catalog, customers, intents | Kept until the group is deleted |

The purge windows are fixed in SQL; the env values are only validated against the caps.

## Health

`GET /system/health` (valid access session) reports `billing`, `billing_provider_stripe`,
`billing_webhooks`, and `billing_sync` components with key names and counts only.
`billing_provider_stripe.per_group` counts groups by credential state; it is `not_ready`
(`no_group_credentials_active`) when groups exist but none has active credentials, and
`degraded` (`group_webhook_secret_missing`) when an active group with `webhooks_enabled` has no
webhook secret. Stripe readiness requires `stripe==15.2.1` and `STRIPE_API_VERSION`
`2026-05-27.dahlia`; the routes themselves do not consult readiness. With `BILLING_ENABLED` on,
`billing` readiness is `not_ready` until `BILLING_ID_HMAC_SECRET`,
`BILLING_PROVIDER_REF_ENCRYPTION_KEY`, and `BILLING_PROVIDER_REF_ENCRYPTION_KEY_ID` are set,
and `billing.readiness.ignored_flags` names the retired switches still set
([feature flags](reference.md#feature-flags)). Disabled billing never degrades the overall
status.

## Design decisions

| Decision | Reason |
| --- | --- |
| Billing facts live behind S2S routes, not in tokens or sessions | Payment state changes independently of login; only the small `plan` projection is added to identity responses, computed at response time |
| The billing group is the unit | Several apps can share one Stripe account and one subscription |
| `api.auth` owns the catalog and creates Stripe Products and Prices | One source of truth for prices; consumers read it instead of hard-coding Stripe ids |
| `features` and labels are opaque | `api.auth` stays out of product rules; consumers interpret them |
| Credentials are write-only, per group, and checked against Stripe before storing | A wrong or foreign key is caught at save time and secrets never leave the server |
| The Portal is restricted to cancellation and payment-method updates | Plan changes go through Checkout, where the consumer controls eligibility |
| Consumers pull; there are no outbound callbacks | Consumers read facts when they need them and own their retries |
| The webhook stores the subscription it reads from Stripe, not what the event says | Stripe does not deliver events in order, and invoices and Checkout Sessions do not carry the subscription's state |
| Billing tables are separate from the Patreon tables | Patreon routes and data are unaffected |

## Known gaps

Behavior of the current code that consumers and operators must plan around.

| Gap | Effect |
| --- | --- |
| Checkout does not bind `price_ref` and labels to the catalog | A trusted caller can charge any price in the group's Stripe account under any label |
| Billing activity is not persisted | `act-cat-091` to `act-cat-106` exist in the runtime constants but not in the SQL seed, and no billing code path writes activity rows |
| Nothing sets `stale_after` | Facts never go `stale` by time; a missed webhook is repaired only by a resync |
| One live subscription per user and billing group can be stored | A second one is charged by Stripe and its facts are refused, so the user pays for both and keeps the old plan until the first one ends; the second is stored then ([reference](reference.md#after-a-subscription-ends)). `incomplete`, `pending`, `stale`, and `unknown` rows hold the slot too. `BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION` refuses the Checkout that would create a second one ([reference](reference.md#second-subscription)), but not two Checkouts opened before either is paid, nor a subscription created in the Stripe Dashboard |
| A new subscription paid while an unpaid one is still `incomplete` is not stored at once | Its events are answered `200` and left `failed` with `fact_write_rejected`; nothing retries them, and the user has no plan. Stripe ends the unpaid one within 23 hours. When that end is stored as `canceled`, a sync job lists the customer's subscriptions and stores the paid one ([reference](reference.md#after-a-subscription-ends)). Where no sync worker runs, or if no event of the unpaid subscription arrives when it ends, the paid one is stored at its next event, normally its next invoice, or when a [resync](usage.md#queue-a-resync) is requested |
| Rows stored as `incomplete` before `incomplete_expired` was read as `canceled` keep the slot | Stripe sends no more events for an ended subscription, so nothing reads them again. Queue the repair with `scripts/migrations/billing_stuck_subscriptions.py` ([runbook](../../RUNBOOKS/stripe-billing.md#subscriptions-stuck-in-incomplete)) |
| A subscription that expired unpaid reads as `canceled` | The user never had the plan, but the status and the `plan` are `canceled`, not `free`. Access is the same |
| A subscription event that cannot be read from Stripe or written is answered `200` once a sync job is queued | Stripe does not redeliver it. The job re-reads the subscription; if the job ends `failed`, the delivery stays `resync_required` until the event is resent or a resync is requested |
| The webhook calls the Stripe API for every subscription event | Each event costs one Stripe read with the group's key and up to 4 seconds. While Stripe is unreachable the plan changes only when the worker runs the queued job |
| A subscription Stripe no longer has is answered `200` and left `failed` | Nothing is written for it. This is expected for a test event whose subscription was deleted, and for a group whose key belongs to another Stripe account |
| The order of two reads is decided by application clocks, to the second | A replica whose clock is behind can have its newer read discarded. The next event or resync for the subscription stores the current state |
| Two writes of a row that is not stored yet deadlock, and MySQL rolls one back | Neither has a row to lock, so each locks the place the row will go. It happens to the first two writes of a user's first subscription in a group, and to the first two writes of a new purchase. Starting a Checkout stores no purchase row: the first purchase event creates it, usually `checkout.session.completed`. The subscription write is run again, up to 3 attempts; the purchase event is answered `500` and Stripe redelivers it. One server process writes one fact at a time, so this needs a second replica or a worker job running at the same moment |
| First writes of two different users can deadlock when their new rows are neighbours in an index | Measured at 1 to 2 pairs in 100 started together on tables of about 3,000 rows, and rarer as the tables grow. The same can happen when one user's subscription ends at the moment a neighbouring user's becomes live again. Handled as above |
| The access check inside the two triggers locks the user's own rows when the binary log is not in `ROW` format | With `binlog_format` `MIXED` or `STATEMENT`, storing a Checkout intent or a new customer keeps a shared lock on what the check reads until the write ends: the user's own membership, group and project rows and the index gaps next to them, 13 locks in the measurement. With `ROW`, the MySQL 8 default, it locks none |
| The purchase lookups by Stripe id need two indexes that existing databases do not have | Without `idx_billing_purchase_payment_hmac` and `idx_billing_purchase_charge_hmac` everything works, but a purchase write and every webhook lookup read and lock the whole purchase table, as before. Add them with `scripts/migrations/billing_purchase_indexes.py` ([runbook](../../RUNBOOKS/stripe-billing.md#billing-writes-lock-only-their-own-rows)) |
| An event with no local user, or one the database refuses, is answered `200` and left `failed` | Stripe does not retry it, because a retry cannot change the answer. After the data is repaired, resend the event ([troubleshooting](troubleshooting.md#webhooks-return-200-but-facts-do-not-change)) |
| Stripe resends an event only during the 15 days after it was created | An older event that was not applied cannot be repaired by resending; request a resync for subscriptions. A purchase that old has no repair path |
| Deliveries recorded before outcomes were tracked stay `received` | They are not deduplicated: resending one processes it again. Purchases stay correct because a purchase never moves backwards; a resent subscription event stores the state Stripe holds when it is resent |
| A credit purchase whose `checkout.session.completed` was never recorded has no purchase row | Its later refund or dispute cannot be attributed. Resending the Checkout event creates the row ([runbook](../../RUNBOOKS/stripe-billing.md#repairing-facts-recorded-before-the-webhook-fixes)) |
| The S2S resync repairs the subscription only | A purchase event that fails is answered `500` and repaired by Stripe's retry; a purchase that already has a row also gets its own sync job |
