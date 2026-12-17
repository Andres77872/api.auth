# Patreon link request flow

What each Patreon request and worker pass does, in order. Fields, response bodies and
status codes are in [reference.md](reference.md); the design behind the steps is in
[architecture.md](architecture.md).

## Link request

`POST /auth/patreon/link/request`, from the signed-in user.

1. The access session is validated; there must be a local user (`401` otherwise).
2. Recent authentication is required: a sign-in or an OAuth reauth of this session
   within `OAUTH_RECENT_REAUTH_SECONDS`. Otherwise `401` `AUTH_1008`.
3. The link-request bucket is spent (user, IP, hint): `429` with the neutral body.
4. The proof-send bucket is spent (user, IP, recipient), on every request and before
   Patreon is contacted: `429` with the neutral body.
5. The Patreon configuration is loaded. Linking must be on and ready (creator token, the
   four peppers and secrets, at least one configured campaign) and
   `explicit_user_intent` must be `true`; otherwise the neutral `202` is returned.
6. Non-consumer accounts get the neutral `202`.
7. Without a `patreon_email_hint`, no member is looked up and the neutral `202` is
   returned. Otherwise every configured campaign is paged through the creator API and the
   e-mail must identify one Patreon account across the results. Two different
   accounts with the same e-mail cannot establish ownership. Before searching,
   validate the operator pin or the exact approved origin. Missing configuration
   returns `503` and an untrusted request origin returns `400`.
8. No member, or a member without an e-mail (hidden or empty): neutral `202`, recorded as
   `patreon_link_rejected` (`member_not_available`, `patreon_email_hidden_or_null`).
9. The member must belong to a configured campaign and carry user and member ids. The
   tier-map mirror is refreshed, then a proof is created in `patreon_link_proofs` and its
   e-mail queued in `email_messages` (template `patreon_link_proof`) to the member's
   Patreon e-mail. The link in the e-mail is
   `<public base URL>/auth/patreon/link/confirm?token=<lookup_id>.<secret>`.
10. `patreon_link_proof_requested` is recorded and the neutral `202` is returned.

Any provider, database or e-mail failure also ends in the neutral `202`. The proof is
delivered by the transactional e-mail worker, not by this request.

## Link confirm

`POST /auth/patreon/link/confirm`, from the same signed-in user, with the token from the
e-mail. The e-mailed URL points at a `POST`-only route, so the front end reads `token`
from it and posts it.

1. Session and recent authentication as for the request: `401`, `401` `AUTH_1008`.
2. The proof-consume bucket is spent (user, IP, lookup id; never the secret): `429`.
3. Linking must be on with a proof pepper, and the token must parse into lookup id and
   secret; otherwise the neutral `202` (`link_status: pending`).
4. One transaction validates the requesting user, token, expiry and attempt
   count. Wrong secrets spend attempts and eight block the proof. Existing
   ownership conflicts and unusable proofs return the neutral `202`.
5. The same transaction consumes the proof and creates the account, membership,
   `linked/pending` result and one recovery job. A technical failure before
   commit rolls back the unit, including successful consumption.
6. With one campaign the API can verify the member again after commit and
   complete the pending recovery. With multiple campaigns the worker reads
   the full set first. A failed provider read or publication leaves the job
   available to the worker. If sync is off, the job waits.

7. Read the effective result back from storage. A successful link returns
   `200 linked`. After an uncertain response, query status before requesting
   another code.

Linking never activates or changes a local e-mail address and never issues credentials.

## Link status

`GET /auth/patreon/link/status`, from the signed-in user.

1. The access session is validated (no recent authentication needed).
2. The status bucket is spent (user, IP): `429` with `link_status: none` and the free
   entitlement.
3. Resolve the active external account and join only the level belonging
   to that account. Missing projections give `linked/pending`. Expired active
   tiers give `stale`. A storage error gives `503` with `INT_7003`.

There is no user selector: only the caller's own state is readable.

## Unlink

`DELETE /auth/patreon/link`, from the signed-in user.

1. Session and recent authentication: `401`, `401` `AUTH_1008`.
2. The unlink bucket is spent (user, IP): `429`.
3. `sp_patreon_unlink_account` closes the account and all its memberships,
   invalidates pending proofs and targeted jobs, clears tier and renewal
   information, and records the change. A later link gets a new identity.
4. `patreon_unlinked` is recorded and `200` is returned. If nothing was linked or the
   procedure refused, the answer is the neutral `202` with `link_status: none`.

Sessions, refresh tokens, cookies and API keys are untouched.

## Webhook

`POST /webhooks/patreon`, from Patreon.

1. The raw body is read before anything else.
2. Invalid configuration, webhooks off or no secret: `503`.
3. `X-Patreon-Signature` must be the HMAC-MD5 of the exact raw bytes with
   `PATREON_WEBHOOK_SECRET`, compared in constant time. On failure the signature-failure
   bucket for the source IP is spent (`429` once exhausted, else `401`) and
   `patreon_webhook_rejected` is recorded. Nothing reaches the ledger.
4. Hash the identifiers and body after verification. Reserve the delivery
   under a unique digest in MySQL. Only a committed final receipt is a
   duplicate. Redelivery resumes unfinished records.
5. An unsupported event, an unconfigured campaign or an identified subject
   with no active link is recorded as `ignored`. A member and campaign can
   resolve an owner when the subject is absent. If the notification lacks
   identifying evidence, schedule a sweep.
6. For an active link, advance its observation version and mark any active
   tier as `pending`. The historical code can still be displayed. Queue a
   refresh for the exact link or combine a burst into a full sweep.
7. Commit the receipt and the work together. `200` confirms durable handling.
   An unconfirmed transaction returns `500` so the sender can retry. A
   notification never establishes a paid tier by itself.

## Worker pass

`scripts/run_patreon_worker.sh` launches `src/workers/patreon_sync_worker.py`.
The process checks work every `PATREON_SYNC_WORKER_POLL_SECONDS`. When sync
is disabled, only scheduled maintenance can run.

1. Mirror the catalog. Queue a due periodic sweep even if there is already
   work. The Redis schedule is updated after MySQL has accepted the job.
   A unique active key merges overlapping requests for a full sweep.
2. Close exhausted pending, retry and expired running jobs. Claim one job
   just before execution, up to `PATREON_SYNC_WORKER_BATCH_SIZE` per pass.
   Eligible full sweeps precede targeted jobs. Other ordering uses priority,
   due time, creation time and job id. Renew the lease every third of its
   duration. The worker name alone cannot authorize an update.
3. Capture the linked accounts and memberships in batches of 500. Read
   all applicable campaigns with the shared creator budgets. Validate
   JSON:API, relationships, identities and the cursor chain. A missing last
   page, local lookup error or capacity limit prevents an absence decision.
4. Consolidate all campaigns per user and publish observations, history and
   the winning tier together. Recheck link, version and lease before commit.
   When a membership disappears, use the next eligible one if available.
   Otherwise close the paid level while keeping the link.
5. A signed notification that arrives during a read invalidates that user's
   older result. Merge repeated work without shortening a provider cooldown.
   A second request during execution can leave one follow-up pass after
   a successful job. A full sweep can settle unclaimed webhook jobs only
   for owners that it successfully publishes.
6. Respect `429` hints. Other transient failures use the job's attempt,
   `PATREON_SYNC_BACKOFF_SECONDS` and retry jitter. A rejected credential
   pauses reads while a single replica attempts rotation if enabled.
   An exhausted job becomes terminal. The application checks expiry on
   each read even while the worker is stopped.
7. Record a complete sweep only after successful publication and completion.
   Heartbeats report process activity separately. The long-running worker
   also checks token expiry hourly and purges retained artifacts daily.

## Manual resync

`POST /internal/users/{user_hash}/entitlements/patreon/resync` (S2S) and
`POST /admin/patreon/resync` (root dashboard) both queue a job for the worker; neither
reads Patreon itself.

S2S, in order: bearer check (`401`), S2S bucket (`429` generic), sync-enqueue bucket
(`429` `status: rate_limited`), sync off (`202` `disabled`), unknown, inactive or unlinked user
(`202` `degraded`), then a `user_member` job is queued (`202` `queued`) and
`patreon_sync_started` is recorded.

Dashboard, in order: root check (`403`), sync off or invalid configuration (`200`
`disabled`), `user_hash` required for `scope: user` (`400`), sync-enqueue bucket with its
own counter (`429` `INT_7005`), unknown user (`404`), no active link (`200`
`not_linked`), then a `user_member` job or, for `scope: all`, one `full_campaign` job is
queued (`200` `queued`).

## S2S entitlement read

`GET /internal/users/{user_hash}/entitlements`, from the companion service.

1. The Patreon configuration is loaded; the S2S switch must be on, a bearer configured,
   and the presented bearer must match in constant time. Otherwise `401`. Cookies and
   user tokens are never considered.
2. The S2S bucket is spent (user hash, calling client, IP): `429`.
3. Use the same effective account and freshness rules as the holder route.
4. Unknown and inactive users get a neutral `200` free projection. A storage
   error returns a generic `503`.

The read never issues sessions and never changes local authentication state.

## Retention

The worker's purge (`sp_patreon_retention_purge`) deletes expired proofs, old webhook
ledger rows and finished sync jobs, and blanks expired quarantined payloads. Links,
memberships, snapshots and entitlement history are never purged. Windows are in
[Retention windows](reference.md#retention-windows).
