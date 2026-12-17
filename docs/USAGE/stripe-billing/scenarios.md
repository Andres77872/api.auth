# Stripe billing scenarios

End-to-end lifecycles that chain several calls. Each lists the steps, the state they leave
behind, and what the consuming service owns. Requests are in [usage](usage.md); fields and
statuses in the [reference](reference.md).

## Onboard a project for billing

1. Prepare the server and seed the provider registry ([usage](usage.md#prepare-the-server)).
2. Create the group, store its credentials, attach the project
   ([usage](usage.md#create-a-billing-group)).
3. Enable provisioning and create the catalog items ([usage](usage.md#build-the-catalog)).
4. Register the webhook endpoint, save its signing secret, enable `webhooks_enabled` and
   `sync_enabled` ([usage](usage.md#connect-the-stripe-webhook)).
5. Enable `checkout_enabled` and, when a restricted portal configuration is stored,
   `portal_enabled` ([usage](usage.md#enable-checkout-and-portal)).

Check: `GET /admin/billing/{group_hash}` shows `readiness.ready` `true`, and the S2S catalog
read returns the items. Before step 5, a consumer in the project already sees the free default
and `plan.state` `free`; a project without a group sees `plan.state` `none`.

## Subscribe a user

1. The consumer reads the catalog and shows the plans.
2. The user picks one; the consumer calls Checkout with `intent_type` `subscription`, the
   item's lookup key, `plan_code`, `tier_code`, and an `Idempotency-Key`.
3. The consumer redirects the user to `url`.
4. Stripe sends `checkout.session.completed`, `customer.subscription.created`, and
   `invoice.paid`, in any order. For each one `api.auth` reads the subscription from Stripe and
   stores its state with the requested labels ([subscription events](reference.md#subscription-events)).
   The first event processed is enough: the fact becomes `trialing` or `active` and the `plan`
   `trial` or `active`.
5. The events carry the same metadata as the Checkout Session, because Checkout copies it onto
   the subscription ([attribution](reference.md#attribution)). An event delivered late stores
   the state Stripe holds at that moment, so it cannot move the subscription back.

Each subscription write drops the user's cached `/auth/validate` results so the next validate
recomputes the plan; the user stays signed in. No session, token, or cookie is issued or changed.

## Change plan

There is no plan-change call. The Customer Portal cannot change plans (its configuration must
have subscription updates off), and a user can have one subscription per billing group. To
move to another plan the user ends the current subscription and then buys the new one:

1. The consumer calls the Portal route and redirects the user to `url`.
2. The user cancels there. Stripe normally keeps the subscription `active` with
   `cancel_at_period_end` `true` until the paid period ends.
3. The consumer waits until the status read returns `canceled` (after
   `customer.subscription.deleted`).
4. The consumer starts a Checkout for the new item with a new idempotency key, as in
   [subscribe a user](#subscribe-a-user).

Do not start the new Checkout while the status is `trialing`, `active`, `past_due`, `unpaid`,
or `paused`. With `BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION` on it is refused with `409` and
`error_code` `EXT_8216` ([reference](reference.md#second-subscription)): show the user that
they already have a plan and offer the Portal. With the flag off the Checkout is created,
Stripe charges the second subscription, and its facts cannot be stored, so the user pays for
both and keeps the old plan until the old subscription ends. The new one is stored then
([reference](reference.md#after-a-subscription-ends)).

The user has no paid plan between the end of the old subscription and the payment of the new
one, and nothing is prorated. `api.auth` never cancels a subscription itself.

## Cancel or update the payment method

1. The consumer calls the Portal route and redirects the user to `url`.
2. The user cancels or changes the card in Stripe.
3. After `customer.subscription.updated`, the fact has `cancel_at_period_end` `true` while the
   status stays `active`, and later renewal invoices keep it. After
   `customer.subscription.deleted`, the fact is `canceled` and the `plan` is `canceled`.
   Payment-method changes produce no fact of their own.

The consumer decides what access a cancelled user keeps until `current_period_end`.

## First payment fails in Checkout

Stripe creates the subscription as `incomplete` and gives the user 23 hours to pay. If they
do not, it ends as `incomplete_expired`, which is stored as `canceled`: the `plan` is
`canceled` although the user never had it. The user can start a new subscription Checkout at
any moment. A new subscription paid during those 23 hours cannot be stored while the unpaid
one is `incomplete`, so the status read keeps returning `incomplete`. When the unpaid one
ends, a sync job stores the paid one and the status becomes `active`
([reference](reference.md#after-a-subscription-ends)).

## Payment failure and recovery

After `invoice.payment_failed`, the fact holds the status Stripe gives the subscription,
normally `past_due`; the `plan` becomes `past_due` with `active` `false`. After a later
`invoice.paid` it holds `active` again. The consumer owns grace periods and lockout; local
authentication is unaffected.

## Sell a credit pack

1. Checkout with `intent_type` `credit_purchase`, the package's lookup key, and
   `credit_product_code` set to the package code. Keep the returned `purchase_ref`.
2. `checkout.session.completed` in `payment` mode records the purchase as `paid` (or `unknown`
   if the session was not complete and paid).
3. The consumer reads the purchase until it is `paid`, then grants the credits in its own
   ledger keyed on `purchase_ref` ([usage](usage.md#grant-credits-for-a-purchase)).

`api.auth` never stores balances or grants credits. Credit packages never appear in the `plan`.

## Refund or dispute a purchase

`charge.refunded` sets `refunded` or `partially_refunded`; `charge.dispute.created` sets
`disputed`; `charge.dispute.closed` sets `dispute_won` or `dispute_lost`. The consumer reads the
new status and applies its own hold or reversal. A refund carries the purchase's metadata
(Checkout sets it on the payment intent, and Stripe copies it onto the charge); a dispute
carries none and is matched to the stored purchase by its charge or payment intent
([attribution](reference.md#attribution)). A purchase must have been recorded from its
`checkout.session.completed` for either to reach it.

## Reprice a plan

1. `PUT /admin/billing/{group_hash}/catalog/{item_hash}` with the new `amount_cents`.
2. A new Stripe Price is created on the same Product with the same lookup key; the old Price is
   deactivated.
3. The catalog read returns the new amount; the lookup key does not change, so consumers need no
   change. `api.auth` does not move existing subscriptions to the new price.

If Stripe rejects the new Price, the item turns `failed` and inactive (it leaves the catalog)
while the old Price stays live. Send the price again to retry.

## Rotate a group's Stripe credentials

1. Roll the key in Stripe.
2. Test it with `POST .../credentials/test`.
3. Save it with `POST .../credentials/rotate` (or `PUT .../credentials`), sending only
   `secret_key`; the stored webhook secret and portal id are kept and re-encrypted under the
   current encryption key.
4. If the webhook signing secret was rolled too, include `webhook_secret`. Until the new secret
   is saved, deliveries fail verification with `401`.

There is no dual-key window: the previous key is discarded at once. Rotating the
`BILLING_PROVIDER_REF_ENCRYPTION_KEY` itself is covered in the
[runbook](../../RUNBOOKS/stripe-billing.md#key-rotation).

## Move a project or retire a group

- Move: detach the project (`DELETE .../projects/{project_hash}`), then attach it to the new
  group. The project's users read the new group's catalog and facts; their subscription in the
  old group is not carried over.
- Pause: set the group `status` to `suspended`. Every capability turns off; webhooks for the
  group get `503`, and Checkout and Portal `422`. Reactivating does not restore capabilities.
- Delete: `DELETE /admin/billing/{group_hash}` succeeds only when no subscription is
  `trialing`, `active`, `past_due`, `unpaid`, or `paused`, and removes the group's local billing
  history. Prefer suspending.

## Roll back billing

Turn off the group's capabilities: Checkout and Portal answer `422`, the webhook `503`, and
resync `disabled`. Or set `BILLING_ENABLED=false` to stop billing everywhere: the S2S routes
answer `401` and the webhook `503`. Stored facts stay in place. With `BILLING_ENABLED` off
every `plan` reads `none`. The
[runbook](../../RUNBOOKS/stripe-billing.md#non-destructive-rollback) has the full procedure.
