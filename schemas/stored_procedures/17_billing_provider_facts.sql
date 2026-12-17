-- ===================================================================================
-- Provider-Agnostic Billing Provider Fact Procedures
-- ===================================================================================
-- Procedures mirror the additive billing_* table family. They never issue local
-- sessions, never mutate JWT/session/cookie state, and never return raw provider refs
-- to consumer-facing callers. Operational refs are accepted only as encrypted
-- ciphertext plus HMAC/fingerprint companions.
-- ===================================================================================

USE magic_auth;

SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;
SET character_set_client = utf8mb4;
SET character_set_connection = utf8mb4;
SET character_set_results = utf8mb4;
SET collation_connection = utf8mb4_unicode_ci;

DELIMITER $$

-- Shared ownership checks also run from integrity triggers. Original Checkout
-- intents are server-created evidence and remain valid after project reassignment.
--
-- Inside a procedure or trigger, `IF EXISTS (SELECT ...)` is a locking read: it takes a
-- shared lock on every index record it examines and keeps it until the transaction
-- ends. Each check below therefore looks rows up by one indexed key at a time, so it
-- locks the rows it matches, or the gap where they would be, and nothing else. A single
-- query joining several keys with OR reads the whole table, locks every row of it, and
-- makes any two writes running at once deadlock.
--
-- `v_user_billing_group_access` is the exception: it is read with `SELECT ... INTO`
-- and filtered by parameters or local variables. Only in that form does MySQL apply
-- the filter inside the view and reach the user's rows by index. Inside `IF EXISTS`,
-- or compared with `NEW.column` in a trigger, it builds the view for every user, and
-- the locking read of `IF EXISTS` then locks every row of `users` and of the group
-- and project tables. A `SELECT ... INTO` takes no row locks.
DROP PROCEDURE IF EXISTS sp_billing_assert_customer_owner$$
CREATE PROCEDURE sp_billing_assert_customer_owner(
    IN p_user_id VARCHAR(64), IN p_group_id VARCHAR(64),
    IN p_provider VARCHAR(32), IN p_customer_id VARCHAR(64)
)
BEGIN
    IF p_customer_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM billing_customers
        WHERE id = p_customer_id AND user_id = p_user_id
          AND billing_group_id = p_group_id AND provider = p_provider
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing customer ownership conflict';
    END IF;
END$$

DROP PROCEDURE IF EXISTS sp_billing_assert_subscription_owner$$
CREATE PROCEDURE sp_billing_assert_subscription_owner(
    IN p_user_id VARCHAR(64), IN p_group_id VARCHAR(64), IN p_provider VARCHAR(32),
    IN p_customer_id VARCHAR(64), IN p_subscription_id VARCHAR(64)
)
BEGIN
    CALL sp_billing_assert_customer_owner(p_user_id, p_group_id, p_provider, p_customer_id);
    IF p_subscription_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM billing_subscriptions
        WHERE id = p_subscription_id AND user_id = p_user_id
          AND billing_group_id = p_group_id AND provider = p_provider
          AND customer_id <=> p_customer_id
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing subscription ownership conflict';
    END IF;
END$$

DROP PROCEDURE IF EXISTS sp_billing_assert_purchase_scope$$
CREATE PROCEDURE sp_billing_assert_purchase_scope(
    IN p_user_id VARCHAR(64), IN p_project_id VARCHAR(64), IN p_group_id VARCHAR(64),
    IN p_provider VARCHAR(32), IN p_customer_id VARCHAR(64),
    IN p_purchase_ref VARCHAR(64), IN p_checkout_ref VARCHAR(64)
)
BEGIN
    DECLARE v_group_access INT DEFAULT 0;
    CALL sp_billing_assert_customer_owner(p_user_id, p_group_id, p_provider, p_customer_id);
    -- An intent found by either ref must be this purchase's own.
    IF EXISTS (
        SELECT 1 FROM billing_checkout_intents
        WHERE checkout_ref = p_checkout_ref
          AND (user_id <> p_user_id OR project_id <> p_project_id
               OR billing_group_id <> p_group_id OR provider <> p_provider
               OR intent_type <> 'credit_purchase'
               OR NOT (purchase_ref <=> p_purchase_ref)
               OR (p_checkout_ref IS NOT NULL AND checkout_ref <> p_checkout_ref))
    ) OR EXISTS (
        SELECT 1 FROM billing_checkout_intents
        WHERE purchase_ref = p_purchase_ref
          AND (user_id <> p_user_id OR project_id <> p_project_id
               OR billing_group_id <> p_group_id OR provider <> p_provider
               OR intent_type <> 'credit_purchase'
               OR NOT (purchase_ref <=> p_purchase_ref)
               OR (p_checkout_ref IS NOT NULL AND checkout_ref <> p_checkout_ref))
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing checkout ownership conflict';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM billing_checkout_intents
        WHERE purchase_ref = p_purchase_ref
          AND user_id = p_user_id AND project_id = p_project_id
          AND billing_group_id = p_group_id AND provider = p_provider
          AND intent_type = 'credit_purchase'
    ) THEN
        -- No Checkout of its own: the user must be able to reach the project's group now.
        -- A plain SELECT filtered by parameters; see the note at the top of this file.
        SELECT COUNT(*) INTO v_group_access FROM v_user_billing_group_access
        WHERE user_id = p_user_id AND project_id = p_project_id
          AND billing_group_id = p_group_id AND billing_group_provider = p_provider;
        IF v_group_access = 0 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing purchase project ownership conflict';
        END IF;
    END IF;
END$$

-- ===================================================================================
-- sp_billing_resolve_user_project
-- Resolve an active user/project scope through the existing groups-of-groups access
-- view. No billing state is required for this procedure to return a scope.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_resolve_user_project$$
CREATE PROCEDURE sp_billing_resolve_user_project(
    IN p_user_hash VARCHAR(255),
    IN p_project_hash VARCHAR(255)
)
BEGIN
    SELECT vupa.user_id,
           vupa.project_id,
           vupa.user_hash,
           vupa.project_hash,
           vupa.access_type
    FROM v_user_project_access vupa
    WHERE vupa.user_hash = p_user_hash
      AND vupa.project_hash = p_project_hash
    LIMIT 1;
END$$

-- ===================================================================================
-- sp_billing_get_current_by_user_project
-- Safe S2S read shape. Resolves the project to its billing group, then reads the
-- group-scoped entitlement. Missing billing group / state returns a free default.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_get_current_by_user_project$$
CREATE PROCEDURE sp_billing_get_current_by_user_project(
    IN p_user_hash VARCHAR(255),
    IN p_project_hash VARCHAR(255),
    IN p_provider VARCHAR(32)
)
BEGIN
    SELECT vupa.user_hash,
           vupa.project_hash,
           bg.billing_group_id,
           bg.billing_group_hash,
           COALESCE(bec.provider, COALESCE(NULLIF(TRIM(p_provider), ''), 'stripe')) AS provider,
           COALESCE(bec.status, 'free') AS status,
           COALESCE(bec.plan_code, 'free') AS plan_code,
           bec.tier_code,
           bec.tier_name,
           COALESCE(bec.link_status, 'none') AS link_status,
           COALESCE(bec.cancel_at_period_end, FALSE) AS cancel_at_period_end,
           bec.current_period_end,
           bec.trial_end,
           bec.last_synced_at,
           bec.stale_after,
           COALESCE(bec.classification_version, 2) AS classification_version,
           2 AS contract_version,
           bc.customer_ref,
           bs.subscription_ref
    FROM v_user_project_access vupa
    LEFT JOIN v_user_billing_group_access bg
      ON bg.user_id = vupa.user_id
     AND bg.project_id = vupa.project_id
    LEFT JOIN billing_entitlements_current bec
      ON bec.user_id = vupa.user_id
     AND bec.billing_group_id = bg.billing_group_id
     AND bec.provider = COALESCE(NULLIF(TRIM(p_provider), ''), 'stripe')
    LEFT JOIN billing_customers bc ON bc.id = bec.customer_id
    LEFT JOIN billing_subscriptions bs ON bs.id = bec.subscription_id
    WHERE vupa.user_hash = p_user_hash
      AND vupa.project_hash = p_project_hash
    LIMIT 1;
END$$

-- ===================================================================================
-- sp_billing_get_session_plan
-- Hot-path projection for /auth/validate's `plan` object. Takes INTERNAL ids (access is
-- already verified by validate_session) and resolves the project to its billing group,
-- returning the subscription entitlement plus a has_billing_group signal. NULL status +
-- has_billing_group=0 => plan state "none"; has_billing_group=1 with no row => "free".
-- Subscriptions only; never returns operational refs.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_get_session_plan$$
CREATE PROCEDURE sp_billing_get_session_plan(
    IN p_user_id VARCHAR(64),
    IN p_project_id VARCHAR(64),
    IN p_provider VARCHAR(32)
)
BEGIN
    SELECT
        COALESCE(NULLIF(TRIM(p_provider), ''), 'stripe') AS provider,
        bgp.billing_group_id AS billing_group_id,
        CASE WHEN bgp.billing_group_id IS NULL THEN 0 ELSE 1 END AS has_billing_group,
        bec.status AS status,
        bec.plan_code AS plan_code,
        bec.tier_code AS tier_code,
        bec.current_period_end AS current_period_end,
        bec.trial_end AS trial_end,
        COALESCE(bec.cancel_at_period_end, FALSE) AS cancel_at_period_end
    FROM (SELECT p_user_id AS user_id, p_project_id AS project_id) s
    LEFT JOIN billing_group_projects bgp
      ON bgp.project_id = s.project_id AND bgp.status = 'active'
    LEFT JOIN billing_entitlements_current bec
      ON bec.user_id = s.user_id
     AND bec.billing_group_id = bgp.billing_group_id
     AND bec.provider = COALESCE(NULLIF(TRIM(p_provider), ''), 'stripe')
    LIMIT 1;
END$$

-- ===================================================================================
-- sp_billing_get_purchase_status_by_ref
-- Safe S2S purchase read for pull-only credit fulfilment. The purchase must belong to
-- this user and to the project it was bought in; a ref of another user or project reads
-- as not found. Normalized facts only, never encrypted provider refs.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_get_purchase_status_by_ref$$
CREATE PROCEDURE sp_billing_get_purchase_status_by_ref(
    IN p_user_hash VARCHAR(255),
    IN p_project_hash VARCHAR(255),
    IN p_purchase_ref VARCHAR(64),
    IN p_provider VARCHAR(32)
)
BEGIN
    SELECT bpe.purchase_ref,
           bpe.provider,
           bpe.status,
           bpe.credit_product_code,
           bpe.quantity,
           bpe.paid_at,
           bpe.refunded_at,
           bpe.disputed_at,
           bpe.last_synced_at,
           bpe.stale_after
    FROM billing_purchase_events bpe
    JOIN v_users u ON bpe.user_id = u.id
    JOIN projects p ON bpe.project_id = p.id
    WHERE bpe.purchase_ref = p_purchase_ref
      AND u.user_hash = p_user_hash
      AND p.project_hash = p_project_hash
      AND bpe.provider = COALESCE(NULLIF(TRIM(p_provider), ''), 'stripe')
      AND NOT EXISTS (
          SELECT 1 FROM billing_checkout_intents ci
          WHERE (ci.checkout_ref = bpe.checkout_ref OR ci.purchase_ref = bpe.purchase_ref)
            AND (ci.user_id <> bpe.user_id OR ci.project_id <> bpe.project_id
                 OR ci.billing_group_id <> bpe.billing_group_id OR ci.provider <> bpe.provider
                 OR ci.intent_type <> 'credit_purchase'
                 OR NOT (ci.purchase_ref <=> bpe.purchase_ref)
                 OR (bpe.checkout_ref IS NOT NULL AND ci.checkout_ref <> bpe.checkout_ref))
      )
      AND (
          EXISTS (
              SELECT 1 FROM billing_checkout_intents ci
              WHERE (ci.checkout_ref = bpe.checkout_ref OR ci.purchase_ref = bpe.purchase_ref)
                AND ci.user_id = bpe.user_id AND ci.project_id = bpe.project_id
                AND ci.billing_group_id = bpe.billing_group_id AND ci.provider = bpe.provider
                AND ci.purchase_ref = bpe.purchase_ref AND ci.intent_type = 'credit_purchase'
          ) OR EXISTS (
              SELECT 1 FROM billing_group_projects bgp
              WHERE bgp.project_id = bpe.project_id AND bgp.billing_group_id = bpe.billing_group_id
                AND bgp.status = 'active'
          )
      )
      AND (bpe.customer_id IS NULL OR EXISTS (
          SELECT 1 FROM billing_customers bc
          WHERE bc.id = bpe.customer_id AND bc.user_id = bpe.user_id
            AND bc.billing_group_id = bpe.billing_group_id AND bc.provider = bpe.provider
      ))
    LIMIT 1;
END$$

-- ===================================================================================
-- sp_billing_checkout_intent_begin
-- Begins an idempotent S2S Checkout intent. Same key + same request returns replay;
-- same key + different request returns conflict without provider side effects.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_checkout_intent_begin$$
CREATE PROCEDURE sp_billing_checkout_intent_begin(
    IN p_intent_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_project_id VARCHAR(64),
    IN p_billing_group_id VARCHAR(64),
    IN p_customer_id VARCHAR(64),
    IN p_provider VARCHAR(32),
    IN p_checkout_ref VARCHAR(64),
    IN p_subscription_ref VARCHAR(64),
    IN p_purchase_ref VARCHAR(64),
    IN p_intent_type VARCHAR(32),
    IN p_provider_price_ref_type VARCHAR(32),
    IN p_provider_price_ref_hmac BINARY(32),
    IN p_provider_price_ref_fingerprint CHAR(12),
    IN p_idempotency_key_hmac BINARY(32),
    IN p_canonical_request_hash BINARY(32),
    IN p_plan_code VARCHAR(64),
    IN p_tier_code VARCHAR(64),
    IN p_tier_name VARCHAR(120),
    IN p_credit_product_code VARCHAR(64),
    IN p_quantity INT,
    IN p_safe_metadata JSON
)
BEGIN
    DECLARE v_existing_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_existing_status VARCHAR(32) DEFAULT NULL;
    DECLARE v_existing_request_hash BINARY(32) DEFAULT NULL;
    DECLARE v_existing_response LONGTEXT DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    IF p_idempotency_key_hmac IS NULL OR OCTET_LENGTH(p_idempotency_key_hmac) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing checkout idempotency HMAC must be 32 bytes';
    END IF;

    IF p_canonical_request_hash IS NULL OR OCTET_LENGTH(p_canonical_request_hash) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing checkout request hash must be 32 bytes';
    END IF;

    START TRANSACTION;

    -- Idempotency scope mirrors the generated active_idempotency_scope column:
    -- subscriptions dedupe per (provider,user,billing_group); credit purchases per
    -- (provider,user,project).
    SELECT id, status, canonical_request_hash, safe_response_json
      INTO v_existing_id, v_existing_status, v_existing_request_hash, v_existing_response
    FROM billing_checkout_intents
    WHERE provider = p_provider
      AND user_id = p_user_id
      AND idempotency_key_hmac = p_idempotency_key_hmac
      AND status IN ('pending','completed')
      AND (
            (p_intent_type = 'subscription' AND billing_group_id = p_billing_group_id)
            OR (p_intent_type <> 'subscription' AND project_id = p_project_id)
          )
    LIMIT 1
    FOR UPDATE;

    IF v_existing_id IS NULL THEN
        INSERT INTO billing_checkout_intents (
            id, user_id, project_id, billing_group_id, customer_id, provider, checkout_ref,
            subscription_ref, purchase_ref, intent_type, provider_price_ref_type,
            provider_price_ref_hmac, provider_price_ref_fingerprint,
            idempotency_key_hmac, canonical_request_hash, plan_code, tier_code,
            tier_name, credit_product_code, quantity, status, created_at, updated_at,
            safe_metadata
        ) VALUES (
            p_intent_id, p_user_id, p_project_id, p_billing_group_id, p_customer_id, p_provider, p_checkout_ref,
            p_subscription_ref, p_purchase_ref, p_intent_type, p_provider_price_ref_type,
            p_provider_price_ref_hmac, p_provider_price_ref_fingerprint,
            p_idempotency_key_hmac, p_canonical_request_hash, p_plan_code, p_tier_code,
            p_tier_name, p_credit_product_code, COALESCE(p_quantity, 1), 'pending', NOW(), NOW(),
            p_safe_metadata
        );

        COMMIT;

        SELECT p_intent_id AS checkout_intent_id,
               p_checkout_ref AS checkout_ref,
               p_purchase_ref AS purchase_ref,
               p_subscription_ref AS subscription_ref,
               'created' AS intent_status,
               NULL AS safe_response_json;
    ELSEIF v_existing_request_hash = p_canonical_request_hash THEN
        COMMIT;

        SELECT v_existing_id AS checkout_intent_id,
               p_checkout_ref AS checkout_ref,
               p_purchase_ref AS purchase_ref,
               p_subscription_ref AS subscription_ref,
               'replay' AS intent_status,
               v_existing_response AS safe_response_json;
    ELSE
        UPDATE billing_checkout_intents
        SET status = 'conflict', updated_at = NOW()
        WHERE id = v_existing_id;

        COMMIT;

        SELECT v_existing_id AS checkout_intent_id,
               NULL AS checkout_ref,
               NULL AS purchase_ref,
               NULL AS subscription_ref,
               'conflict' AS intent_status,
               NULL AS safe_response_json;
    END IF;
END$$

-- ===================================================================================
-- sp_billing_checkout_intent_complete
-- Completes Checkout intent with encrypted provider session evidence and safe replay
-- response metadata only.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_checkout_intent_complete$$
CREATE PROCEDURE sp_billing_checkout_intent_complete(
    IN p_intent_id VARCHAR(64),
    IN p_status VARCHAR(32),
    IN p_provider_checkout_session_id_ciphertext LONGBLOB,
    IN p_provider_checkout_session_id_hmac BINARY(32),
    IN p_provider_checkout_session_id_fingerprint CHAR(12),
    IN p_provider_ref_key_id VARCHAR(128),
    IN p_hosted_session_fingerprint CHAR(12),
    IN p_safe_response_json JSON,
    IN p_completed_at DATETIME
)
BEGIN
    UPDATE billing_checkout_intents
    SET status = COALESCE(NULLIF(TRIM(p_status), ''), 'completed'),
        provider_checkout_session_id_ciphertext = p_provider_checkout_session_id_ciphertext,
        provider_checkout_session_id_hmac = p_provider_checkout_session_id_hmac,
        provider_checkout_session_id_fingerprint = p_provider_checkout_session_id_fingerprint,
        provider_ref_key_id = p_provider_ref_key_id,
        provider_ref_encryption_alg = CASE WHEN p_provider_checkout_session_id_ciphertext IS NULL THEN NULL ELSE 'fernet-v1' END,
        hosted_session_fingerprint = p_hosted_session_fingerprint,
        safe_response_json = p_safe_response_json,
        completed_at = COALESCE(p_completed_at, NOW()),
        updated_at = NOW()
    WHERE id = p_intent_id;

    SELECT p_intent_id AS checkout_intent_id,
           COALESCE(NULLIF(TRIM(p_status), ''), 'completed') AS intent_status;
END$$

-- ===================================================================================
-- sp_billing_customer_upsert
-- Upserts one encrypted provider customer ref per (user, project, provider).
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_assert_customer_upsert$$
CREATE PROCEDURE sp_billing_assert_customer_upsert(
    IN p_id VARCHAR(64), IN p_user VARCHAR(64), IN p_group VARCHAR(64),
    IN p_provider VARCHAR(32), IN p_ref VARCHAR(64), IN p_hmac BINARY(32)
)
BEGIN
    -- A row found by any of its four keys must be this user's customer for this group,
    -- provider and provider id: the row id, the customer ref, the provider id, and the
    -- one live customer of the (user, group, provider) scope. The last lookup goes
    -- through the generated column of that scope's unique key.
    IF EXISTS (
        SELECT 1 FROM billing_customers
        WHERE id = p_id
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR NOT (provider_customer_id_hmac <=> p_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_customers
        WHERE customer_ref = p_ref
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR NOT (provider_customer_id_hmac <=> p_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_customers
        WHERE provider = p_provider AND provider_customer_id_hmac = p_hmac
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR NOT (provider_customer_id_hmac <=> p_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_customers
        WHERE active_user_group_provider = CONCAT(p_user, ':', p_group, ':', p_provider)
          AND user_id = p_user AND billing_group_id = p_group AND provider = p_provider
          AND status IN ('creating','active','stale')
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR NOT (provider_customer_id_hmac <=> p_hmac))
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing customer upsert ownership conflict';
    END IF;
END$$

DROP PROCEDURE IF EXISTS sp_billing_assert_subscription_upsert$$
CREATE PROCEDURE sp_billing_assert_subscription_upsert(
    IN p_id VARCHAR(64), IN p_user VARCHAR(64), IN p_group VARCHAR(64),
    IN p_provider VARCHAR(32), IN p_customer VARCHAR(64),
    IN p_ref VARCHAR(64), IN p_hmac BINARY(32)
)
BEGIN
    CALL sp_billing_assert_customer_owner(p_user, p_group, p_provider, p_customer);
    -- A row found by any of its four keys must be this user's subscription for this
    -- group, provider and customer, with this provider id when both are known: the row
    -- id, the subscription ref, the provider id, and the one live subscription of the
    -- (user, group, provider) scope. The last lookup goes through the generated column
    -- of that scope's unique key.
    IF EXISTS (
        SELECT 1 FROM billing_subscriptions
        WHERE id = p_id
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR customer_id <> p_customer
               OR (p_hmac IS NOT NULL AND provider_subscription_id_hmac IS NOT NULL
                   AND provider_subscription_id_hmac <> p_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_subscriptions
        WHERE subscription_ref = p_ref
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR customer_id <> p_customer
               OR (p_hmac IS NOT NULL AND provider_subscription_id_hmac IS NOT NULL
                   AND provider_subscription_id_hmac <> p_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_subscriptions
        WHERE provider = p_provider AND provider_subscription_id_hmac = p_hmac
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR customer_id <> p_customer
               OR (p_hmac IS NOT NULL AND provider_subscription_id_hmac IS NOT NULL
                   AND provider_subscription_id_hmac <> p_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_subscriptions
        WHERE active_user_group_provider = CONCAT(p_user, ':', p_group, ':', p_provider)
          AND user_id = p_user AND billing_group_id = p_group AND provider = p_provider
          AND status IN ('pending','incomplete','trialing','active','past_due','unpaid','paused','stale','unknown')
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider
               OR customer_id <> p_customer
               OR (p_hmac IS NOT NULL AND provider_subscription_id_hmac IS NOT NULL
                   AND provider_subscription_id_hmac <> p_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_checkout_intents WHERE subscription_ref = p_ref
          AND (user_id <> p_user OR billing_group_id <> p_group OR provider <> p_provider)
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing subscription upsert ownership conflict';
    END IF;
END$$

DROP PROCEDURE IF EXISTS sp_billing_assert_purchase_upsert$$
CREATE PROCEDURE sp_billing_assert_purchase_upsert(
    IN p_id VARCHAR(64), IN p_user VARCHAR(64), IN p_project VARCHAR(64), IN p_group VARCHAR(64),
    IN p_provider VARCHAR(32), IN p_ref VARCHAR(64),
    IN p_payment_hmac BINARY(32), IN p_charge_hmac BINARY(32)
)
BEGIN
    -- A row found by any of its four keys must be this purchase: the row id, the purchase
    -- ref, the payment intent id and the charge id.
    --
    -- The two provider-id lookups name their index. Left to choose, the optimizer can
    -- take another index that starts with `provider` and read every row, which locks the
    -- whole table again. This form of hint is skipped with a warning when the index does
    -- not exist, so the procedure still works on a database the indexes have not reached.
    IF EXISTS (
        SELECT 1 FROM billing_purchase_events
        WHERE id = p_id
          AND (user_id <> p_user OR project_id <> p_project OR billing_group_id <> p_group
               OR provider <> p_provider OR purchase_ref <> p_ref)
    ) OR EXISTS (
        SELECT 1 FROM billing_purchase_events
        WHERE purchase_ref = p_ref
          AND (user_id <> p_user OR project_id <> p_project OR billing_group_id <> p_group
               OR provider <> p_provider OR purchase_ref <> p_ref)
    ) OR EXISTS (
        SELECT /*+ INDEX(billing_purchase_events idx_billing_purchase_payment_hmac) */ 1
        FROM billing_purchase_events
        WHERE provider = p_provider AND provider_payment_intent_id_hmac = p_payment_hmac
          AND (user_id <> p_user OR project_id <> p_project OR billing_group_id <> p_group
               OR provider <> p_provider OR purchase_ref <> p_ref)
    ) OR EXISTS (
        SELECT /*+ INDEX(billing_purchase_events idx_billing_purchase_charge_hmac) */ 1
        FROM billing_purchase_events
        WHERE provider = p_provider AND provider_charge_id_hmac = p_charge_hmac
          AND (user_id <> p_user OR project_id <> p_project OR billing_group_id <> p_group
               OR provider <> p_provider OR purchase_ref <> p_ref)
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing purchase upsert ownership conflict';
    END IF;
END$$

DROP PROCEDURE IF EXISTS sp_billing_customer_upsert$$
CREATE PROCEDURE sp_billing_customer_upsert(
    IN p_customer_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_billing_group_id VARCHAR(64),
    IN p_provider VARCHAR(32),
    IN p_customer_ref VARCHAR(64),
    IN p_provider_customer_id_ciphertext LONGBLOB,
    IN p_provider_customer_id_hmac BINARY(32),
    IN p_provider_customer_id_fingerprint CHAR(12),
    IN p_provider_ref_key_id VARCHAR(128),
    IN p_status VARCHAR(32),
    IN p_safe_metadata JSON
)
BEGIN
    DECLARE v_locked_customer_id VARCHAR(64) DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    IF p_provider_customer_id_hmac IS NULL OR OCTET_LENGTH(p_provider_customer_id_hmac) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing customer HMAC must be 32 bytes';
    END IF;

    START TRANSACTION;

    -- Lock the customer this upsert changes before the ownership check reads it. A second
    -- upsert of the same customer waits here holding nothing. Checking first would leave
    -- both holding a shared lock on the row, each waiting for the other: a deadlock.
    SELECT id INTO v_locked_customer_id
    FROM billing_customers
    WHERE provider = p_provider AND provider_customer_id_hmac = p_provider_customer_id_hmac
    LIMIT 1
    FOR UPDATE;

    CALL sp_billing_assert_customer_upsert(p_customer_id, p_user_id, p_billing_group_id,
        p_provider, p_customer_ref, p_provider_customer_id_hmac);

    INSERT INTO billing_customers (
        id, user_id, billing_group_id, provider, customer_ref,
        provider_customer_id_ciphertext, provider_customer_id_hmac,
        provider_customer_id_fingerprint, provider_ref_key_id,
        provider_ref_encryption_alg, status, created_at, updated_at, safe_metadata
    ) VALUES (
        p_customer_id, p_user_id, p_billing_group_id, p_provider, p_customer_ref,
        p_provider_customer_id_ciphertext, p_provider_customer_id_hmac,
        p_provider_customer_id_fingerprint, p_provider_ref_key_id,
        'fernet-v1', COALESCE(NULLIF(TRIM(p_status), ''), 'active'), NOW(), NOW(), p_safe_metadata
    ) ON DUPLICATE KEY UPDATE
        provider_customer_id_ciphertext = VALUES(provider_customer_id_ciphertext),
        provider_customer_id_hmac = VALUES(provider_customer_id_hmac),
        provider_customer_id_fingerprint = VALUES(provider_customer_id_fingerprint),
        provider_ref_key_id = VALUES(provider_ref_key_id),
        provider_ref_encryption_alg = VALUES(provider_ref_encryption_alg),
        status = VALUES(status),
        safe_metadata = COALESCE(VALUES(safe_metadata), safe_metadata),
        updated_at = NOW();

    CALL sp_billing_assert_customer_upsert(p_customer_id, p_user_id, p_billing_group_id,
        p_provider, p_customer_ref, p_provider_customer_id_hmac);
    COMMIT;

    SELECT id AS customer_id,
           customer_ref,
           status AS customer_status
    FROM billing_customers
    WHERE user_id = p_user_id
      AND billing_group_id = p_billing_group_id
      AND provider = p_provider
      AND status IN ('creating','active','stale')
    LIMIT 1;
END$$

-- ===================================================================================
-- sp_billing_get_customer_operational_ref
-- Server-only read of encrypted provider customer ref. No S2S DTO may expose it.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_get_customer_operational_ref$$
CREATE PROCEDURE sp_billing_get_customer_operational_ref(
    IN p_user_id VARCHAR(64),
    IN p_billing_group_id VARCHAR(64),
    IN p_provider VARCHAR(32)
)
BEGIN
    SELECT id AS customer_id,
           customer_ref,
           provider,
           provider_customer_id_ciphertext,
           provider_customer_id_hmac,
           provider_customer_id_fingerprint,
           provider_ref_key_id,
           provider_ref_encryption_alg,
           status
    FROM billing_customers
    WHERE user_id = p_user_id
      AND billing_group_id = p_billing_group_id
      AND provider = p_provider
      AND status IN ('creating','active','stale')
    LIMIT 1;
END$$

-- ===================================================================================
-- sp_billing_webhook_delivery_record
-- Records provider webhook idempotency evidence and decides whether this delivery is
-- processed. The caller reports the outcome with sp_billing_webhook_delivery_mark.
--
--   delivery_status  in_progress  meaning
--   accepted         0            new event, or a retry of one that did not finish:
--                                 process it
--   replay           0            already processed: acknowledge without processing
--   replay           1            another delivery of this event is being processed:
--                                 answer with a retryable error
--
-- Only `processed` (shown as `replay` once it is delivered again) is final. A delivery
-- left `failed`, `resync_required`, `ignored` or `rejected`, and one left `received` or
-- `processing` past its lease because the process died, is accepted again, so a provider
-- retry or a manual resend repairs it. `previous_status` is the state found, NULL for a
-- new event.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_webhook_delivery_record$$
CREATE PROCEDURE sp_billing_webhook_delivery_record(
    IN p_delivery_id VARCHAR(64),
    IN p_provider VARCHAR(32),
    IN p_billing_group_id VARCHAR(64),
    IN p_provider_event_id_hmac BINARY(32),
    IN p_provider_event_id_fingerprint CHAR(12),
    IN p_event_type VARCHAR(96),
    IN p_raw_body_sha256 BINARY(32),
    IN p_signature_valid BOOLEAN,
    IN p_status VARCHAR(32),
    IN p_sanitized_metadata JSON
)
BEGIN
    -- Processing lease: how long an accepted delivery may stay unfinished before another
    -- delivery of the same event takes it over. It protects one webhook event from being
    -- processed twice at once, and bounds how long a crashed delivery blocks its retry.
    DECLARE v_lease_seconds INT DEFAULT 600;
    DECLARE v_existing_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_existing_status VARCHAR(32) DEFAULT NULL;
    DECLARE v_lease_until DATETIME DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    IF p_provider_event_id_hmac IS NULL OR OCTET_LENGTH(p_provider_event_id_hmac) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing webhook event HMAC must be 32 bytes';
    END IF;

    IF p_raw_body_sha256 IS NULL OR OCTET_LENGTH(p_raw_body_sha256) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing webhook body digest must be 32 bytes';
    END IF;

    START TRANSACTION;

    -- Dedupe scope is per (provider, billing_group, event) so two separate Stripe
    -- accounts cannot collide in the evt_ namespace. Rows written before the lease
    -- existed have no retry_after_at; their lease counts from received_at.
    SELECT id, status,
           COALESCE(retry_after_at, DATE_ADD(received_at, INTERVAL v_lease_seconds SECOND))
      INTO v_existing_id, v_existing_status, v_lease_until
    FROM billing_webhook_deliveries
    WHERE provider = p_provider
      AND billing_group_id = p_billing_group_id
      AND provider_event_id_hmac = p_provider_event_id_hmac
    LIMIT 1
    FOR UPDATE;

    IF v_existing_id IS NULL THEN
        INSERT INTO billing_webhook_deliveries (
            id, provider, billing_group_id, provider_event_id_hmac, provider_event_id_fingerprint,
            event_type, raw_body_sha256, signature_valid, status, received_at,
            expires_at, retry_after_at, sanitized_metadata
        ) VALUES (
            p_delivery_id, p_provider, p_billing_group_id, p_provider_event_id_hmac, p_provider_event_id_fingerprint,
            p_event_type, p_raw_body_sha256, COALESCE(p_signature_valid, FALSE),
            COALESCE(NULLIF(TRIM(p_status), ''), 'received'), NOW(),
            DATE_ADD(NOW(), INTERVAL 90 DAY), DATE_ADD(NOW(), INTERVAL v_lease_seconds SECOND),
            p_sanitized_metadata
        );
        COMMIT;
        SELECT p_delivery_id AS delivery_id, 'accepted' AS delivery_status,
               0 AS in_progress, NULL AS previous_status;
    ELSEIF v_existing_status IN ('processed','replay') THEN
        UPDATE billing_webhook_deliveries
        SET status = 'replay'
        WHERE id = v_existing_id;
        COMMIT;
        SELECT v_existing_id AS delivery_id, 'replay' AS delivery_status,
               0 AS in_progress, v_existing_status AS previous_status;
    ELSEIF v_existing_status IN ('received','processing') AND v_lease_until > NOW() THEN
        COMMIT;
        SELECT v_existing_id AS delivery_id, 'replay' AS delivery_status,
               1 AS in_progress, v_existing_status AS previous_status;
    ELSE
        UPDATE billing_webhook_deliveries
        SET status = 'processing',
            processed_at = NULL,
            retry_after_at = DATE_ADD(NOW(), INTERVAL v_lease_seconds SECOND)
        WHERE id = v_existing_id;
        COMMIT;
        SELECT v_existing_id AS delivery_id, 'accepted' AS delivery_status,
               0 AS in_progress, v_existing_status AS previous_status;
    END IF;
END$$

-- ===================================================================================
-- sp_billing_webhook_delivery_mark
-- Records how one accepted delivery ended and releases its lease.
--   processed        facts written; final
--   ignored          event type not handled or disabled; nothing written
--   resync_required  not written, but a sync job was queued to repair it
--   failed           not written and nothing queued; p_reason says why
-- A late report from a delivery that lost its lease cannot turn a processed delivery
-- back into an unfinished one. p_reason is a fixed code chosen by the server, never
-- provider data.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_webhook_delivery_mark$$
CREATE PROCEDURE sp_billing_webhook_delivery_mark(
    IN p_delivery_id VARCHAR(64),
    IN p_status VARCHAR(32),
    IN p_reason VARCHAR(128)
)
BEGIN
    DECLARE v_rows_updated INT DEFAULT 0;

    IF p_status IS NULL OR p_status NOT IN ('processed','ignored','failed','resync_required') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Unsupported billing webhook delivery status';
    END IF;

    UPDATE billing_webhook_deliveries
    SET status = p_status,
        processed_at = NOW(),
        retry_after_at = NULL,
        sanitized_metadata = CASE
            WHEN NULLIF(TRIM(p_reason), '') IS NULL THEN sanitized_metadata
            ELSE JSON_SET(
                CASE WHEN JSON_TYPE(sanitized_metadata) = 'OBJECT' THEN sanitized_metadata ELSE JSON_OBJECT() END,
                '$.outcome', TRIM(p_reason))
        END
    WHERE id = p_delivery_id
      AND (p_status = 'processed' OR status NOT IN ('processed','replay'));
    SET v_rows_updated = ROW_COUNT();

    SELECT p_delivery_id AS delivery_id, p_status AS delivery_status, v_rows_updated AS rows_updated;
END$$

-- ===================================================================================
-- sp_billing_subscription_observe
-- Appends subscription snapshot/history and upserts current safe billing facts.
--
-- `p_observed_at` is when the caller started reading the subscription from the
-- provider. Two readers can finish in the opposite order they started, so a read that
-- started before the one already stored (`last_synced_at`) is discarded: nothing is
-- written, `applied` is 0, and `status` and `plan_code` are the stored ones. A read
-- that started in the same second as the stored one is applied; the column keeps
-- whole seconds. `applied` is 1 for every write.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_subscription_observe$$
CREATE PROCEDURE sp_billing_subscription_observe(
    IN p_snapshot_id VARCHAR(64),
    IN p_history_id VARCHAR(64),
    IN p_current_id VARCHAR(64),
    IN p_subscription_id VARCHAR(64),
    IN p_customer_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_billing_group_id VARCHAR(64),
    IN p_provider VARCHAR(32),
    IN p_subscription_ref VARCHAR(64),
    IN p_provider_subscription_id_ciphertext LONGBLOB,
    IN p_provider_subscription_id_hmac BINARY(32),
    IN p_provider_subscription_id_fingerprint CHAR(12),
    IN p_provider_ref_key_id VARCHAR(128),
    IN p_observed_at DATETIME,
    IN p_sync_source VARCHAR(32),
    IN p_normalized_status VARCHAR(32),
    IN p_plan_code VARCHAR(64),
    IN p_tier_code VARCHAR(64),
    IN p_tier_name VARCHAR(120),
    IN p_cancel_at_period_end BOOLEAN,
    IN p_current_period_end DATETIME,
    IN p_trial_end DATETIME,
    IN p_payload_hash BINARY(32),
    IN p_is_complete BOOLEAN,
    IN p_requires_resync BOOLEAN,
    IN p_stale_after DATETIME,
    IN p_reason VARCHAR(128),
    IN p_safe_metadata JSON
)
proc: BEGIN
    DECLARE v_subscription_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_status VARCHAR(32) DEFAULT NULL;
    DECLARE v_previous_plan_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_tier_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_current_row_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_stored_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_stored_ref VARCHAR(64) DEFAULT NULL;
    DECLARE v_stored_status VARCHAR(32) DEFAULT NULL;
    DECLARE v_stored_plan_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_stored_synced_at DATETIME DEFAULT NULL;
    DECLARE v_status VARCHAR(32) DEFAULT 'unknown';
    DECLARE v_plan_code VARCHAR(64) DEFAULT 'free';
    DECLARE v_tier_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_tier_name VARCHAR(120) DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    SET v_status = COALESCE(NULLIF(TRIM(p_normalized_status), ''), 'unknown');
    SET v_plan_code = CASE WHEN v_status IN ('free','canceled','former','unknown') THEN 'free' ELSE COALESCE(NULLIF(TRIM(p_plan_code), ''), 'free') END;
    SET v_tier_code = CASE WHEN v_plan_code = 'free' THEN NULL ELSE p_tier_code END;
    SET v_tier_name = CASE WHEN v_plan_code = 'free' THEN NULL ELSE p_tier_name END;

    START TRANSACTION;

    -- This write locks its own rows first, before any ownership check reads them: the
    -- current entitlement of the (user, group, provider) scope, then the subscription.
    -- A second write for the same scope waits on the first of these holding nothing, so
    -- the two run one after the other. Checking first would leave both holding a shared
    -- lock on the same row, each waiting for the other to release it: a deadlock.
    SELECT id, status, plan_code, tier_code
      INTO v_current_row_id, v_previous_status, v_previous_plan_code, v_previous_tier_code
    FROM billing_entitlements_current
    WHERE user_id = p_user_id
      AND billing_group_id = p_billing_group_id
      AND provider = p_provider
    LIMIT 1
    FOR UPDATE;

    -- The row of this subscription, if it is already stored. Its provider id identifies
    -- it; the row id and ref cover rows stored before their provider id was known. These
    -- are locking reads on purpose: they see what a concurrent writer just committed,
    -- which a plain read inside this transaction would not. One unique key per read, so
    -- each locks a single row.
    IF p_provider_subscription_id_hmac IS NOT NULL THEN
        SELECT id, subscription_ref, status, plan_code, last_synced_at
          INTO v_stored_id, v_stored_ref, v_stored_status, v_stored_plan_code, v_stored_synced_at
        FROM billing_subscriptions
        WHERE provider = p_provider AND provider_subscription_id_hmac = p_provider_subscription_id_hmac
        LIMIT 1
        FOR UPDATE;
    END IF;
    IF v_stored_id IS NULL THEN
        SELECT id, subscription_ref, status, plan_code, last_synced_at
          INTO v_stored_id, v_stored_ref, v_stored_status, v_stored_plan_code, v_stored_synced_at
        FROM billing_subscriptions
        WHERE id = p_subscription_id
        LIMIT 1
        FOR UPDATE;
    END IF;
    IF v_stored_id IS NULL THEN
        SELECT id, subscription_ref, status, plan_code, last_synced_at
          INTO v_stored_id, v_stored_ref, v_stored_status, v_stored_plan_code, v_stored_synced_at
        FROM billing_subscriptions
        WHERE subscription_ref = p_subscription_ref
        LIMIT 1
        FOR UPDATE;
    END IF;

    CALL sp_billing_assert_subscription_upsert(p_subscription_id, p_user_id, p_billing_group_id,
        p_provider, p_customer_id, p_subscription_ref, p_provider_subscription_id_hmac);
    IF EXISTS (
        SELECT 1 FROM billing_entitlements_current WHERE id = p_current_id
          AND (user_id <> p_user_id OR billing_group_id <> p_billing_group_id OR provider <> p_provider)
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing entitlement upsert ownership conflict';
    END IF;

    IF p_observed_at IS NOT NULL AND v_stored_synced_at IS NOT NULL AND p_observed_at < v_stored_synced_at THEN
        COMMIT;
        SELECT v_stored_id AS subscription_id,
               v_stored_ref AS subscription_ref,
               v_stored_status AS status,
               v_stored_plan_code AS plan_code,
               0 AS applied;
        LEAVE proc;
    END IF;

    INSERT INTO billing_subscriptions (
        id, user_id, billing_group_id, customer_id, provider, subscription_ref,
        provider_subscription_id_ciphertext, provider_subscription_id_hmac,
        provider_subscription_id_fingerprint, provider_ref_key_id,
        provider_ref_encryption_alg, status, plan_code, tier_code, tier_name,
        cancel_at_period_end, current_period_end, trial_end, last_synced_at,
        stale_after, created_at, updated_at, safe_metadata
    ) VALUES (
        p_subscription_id, p_user_id, p_billing_group_id, p_customer_id, p_provider, p_subscription_ref,
        p_provider_subscription_id_ciphertext, p_provider_subscription_id_hmac,
        p_provider_subscription_id_fingerprint, p_provider_ref_key_id,
        CASE WHEN p_provider_subscription_id_ciphertext IS NULL THEN NULL ELSE 'fernet-v1' END,
        v_status, v_plan_code, v_tier_code, v_tier_name,
        COALESCE(p_cancel_at_period_end, FALSE), p_current_period_end, p_trial_end,
        COALESCE(p_observed_at, NOW()), p_stale_after, NOW(), NOW(), p_safe_metadata
    ) ON DUPLICATE KEY UPDATE
        provider_subscription_id_ciphertext = COALESCE(VALUES(provider_subscription_id_ciphertext), provider_subscription_id_ciphertext),
        provider_subscription_id_hmac = COALESCE(VALUES(provider_subscription_id_hmac), provider_subscription_id_hmac),
        provider_subscription_id_fingerprint = COALESCE(VALUES(provider_subscription_id_fingerprint), provider_subscription_id_fingerprint),
        provider_ref_key_id = COALESCE(VALUES(provider_ref_key_id), provider_ref_key_id),
        provider_ref_encryption_alg = COALESCE(VALUES(provider_ref_encryption_alg), provider_ref_encryption_alg),
        status = VALUES(status),
        plan_code = VALUES(plan_code),
        tier_code = VALUES(tier_code),
        tier_name = VALUES(tier_name),
        cancel_at_period_end = VALUES(cancel_at_period_end),
        current_period_end = COALESCE(VALUES(current_period_end), current_period_end),
        trial_end = COALESCE(VALUES(trial_end), trial_end),
        last_synced_at = VALUES(last_synced_at),
        stale_after = VALUES(stale_after),
        safe_metadata = COALESCE(VALUES(safe_metadata), safe_metadata),
        updated_at = NOW();

    SELECT id INTO v_subscription_id
    FROM billing_subscriptions
    WHERE subscription_ref = p_subscription_ref
    LIMIT 1;

    -- The upsert may have matched an existing row by provider id or by the active
    -- (user, group, provider) scope; that row keeps its own subscription_ref.
    IF v_subscription_id IS NULL AND p_provider_subscription_id_hmac IS NOT NULL THEN
        SELECT id INTO v_subscription_id
        FROM billing_subscriptions
        WHERE provider = p_provider
          AND provider_subscription_id_hmac = p_provider_subscription_id_hmac
        LIMIT 1;
    END IF;
    IF v_subscription_id IS NULL THEN
        SELECT id INTO v_subscription_id
        FROM billing_subscriptions
        WHERE user_id = p_user_id
          AND billing_group_id = p_billing_group_id
          AND provider = p_provider
        ORDER BY COALESCE(updated_at, created_at) DESC
        LIMIT 1;
    END IF;

    CALL sp_billing_assert_subscription_upsert(p_subscription_id, p_user_id, p_billing_group_id,
        p_provider, p_customer_id, p_subscription_ref, p_provider_subscription_id_hmac);
    CALL sp_billing_assert_subscription_owner(p_user_id, p_billing_group_id, p_provider,
        p_customer_id, v_subscription_id);

    INSERT INTO billing_subscription_snapshots (
        id, subscription_id, customer_id, user_id, billing_group_id, provider,
        observed_at, sync_source, normalized_status, plan_code, tier_code, tier_name,
        cancel_at_period_end, current_period_end, trial_end, payload_hash,
        is_complete, requires_resync, created_at, sanitized_metadata
    ) VALUES (
        p_snapshot_id, v_subscription_id, p_customer_id, p_user_id, p_billing_group_id, p_provider,
        COALESCE(p_observed_at, NOW()), p_sync_source, v_status, v_plan_code, v_tier_code, v_tier_name,
        COALESCE(p_cancel_at_period_end, FALSE), p_current_period_end, p_trial_end, p_payload_hash,
        COALESCE(p_is_complete, FALSE), COALESCE(p_requires_resync, FALSE), NOW(), p_safe_metadata
    ) ON DUPLICATE KEY UPDATE
        requires_resync = VALUES(requires_resync),
        sanitized_metadata = COALESCE(VALUES(sanitized_metadata), sanitized_metadata);

    -- Checked after the insert, not before it. The snapshot id is new on every write,
    -- and looking up an id that is not stored yet locks the place it will go: two writes
    -- doing that side by side each block the other's insert. Looked up now, the id is
    -- either the row just inserted or a row of another owner that the insert matched,
    -- which is rejected here and rolled back with the rest of the transaction.
    IF EXISTS (
        SELECT 1 FROM billing_subscription_snapshots WHERE id = p_snapshot_id
          AND (user_id <> p_user_id OR billing_group_id <> p_billing_group_id OR provider <> p_provider
               OR customer_id <> p_customer_id OR subscription_id <> v_subscription_id)
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing snapshot upsert ownership conflict';
    END IF;

    -- A scope that already has its entitlement row is updated through that row's id,
    -- which this transaction has locked. Inserting under the caller's new id first would
    -- need room in the index next to other writes' ids, and wait for them.
    INSERT INTO billing_entitlements_current (
        id, user_id, billing_group_id, provider, customer_id, subscription_id, status,
        link_status, plan_code, tier_code, tier_name, cancel_at_period_end,
        current_period_end, trial_end, last_synced_at, stale_after, sync_source,
        classification_version, safe_metadata, created_at, updated_at
    ) VALUES (
        COALESCE(v_current_row_id, p_current_id, CONCAT('bec-', REPLACE(UUID(), '-', ''))), p_user_id, p_billing_group_id,
        p_provider, p_customer_id, v_subscription_id, v_status,
        CASE WHEN v_status = 'free' THEN 'none' ELSE 'linked' END,
        v_plan_code, v_tier_code, v_tier_name, COALESCE(p_cancel_at_period_end, FALSE),
        p_current_period_end, p_trial_end, COALESCE(p_observed_at, NOW()), p_stale_after,
        p_sync_source, 2, p_safe_metadata, NOW(), NOW()
    ) ON DUPLICATE KEY UPDATE
        customer_id = VALUES(customer_id),
        subscription_id = VALUES(subscription_id),
        status = VALUES(status),
        link_status = VALUES(link_status),
        plan_code = VALUES(plan_code),
        tier_code = VALUES(tier_code),
        tier_name = VALUES(tier_name),
        cancel_at_period_end = VALUES(cancel_at_period_end),
        current_period_end = COALESCE(VALUES(current_period_end), current_period_end),
        trial_end = COALESCE(VALUES(trial_end), trial_end),
        last_synced_at = VALUES(last_synced_at),
        stale_after = VALUES(stale_after),
        sync_source = VALUES(sync_source),
        safe_metadata = VALUES(safe_metadata),
        updated_at = NOW();

    IF NOT EXISTS (
        SELECT 1 FROM billing_entitlements_current
        WHERE user_id = p_user_id AND billing_group_id = p_billing_group_id AND provider = p_provider
          AND customer_id = p_customer_id AND subscription_id = v_subscription_id
    ) OR EXISTS (
        SELECT 1 FROM billing_entitlements_current WHERE id = p_current_id
          AND (user_id <> p_user_id OR billing_group_id <> p_billing_group_id OR provider <> p_provider)
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing entitlement upsert ownership conflict';
    END IF;

    INSERT INTO billing_entitlement_history (
        id, user_id, billing_group_id, provider, customer_id, subscription_id,
        previous_status, new_status, previous_plan_code, new_plan_code,
        previous_tier_code, new_tier_code, link_status, reason, sync_source,
        observed_at, created_at, sanitized_metadata
    ) VALUES (
        COALESCE(p_history_id, CONCAT('beh-', REPLACE(UUID(), '-', ''))), p_user_id, p_billing_group_id,
        p_provider, p_customer_id, v_subscription_id, v_previous_status, v_status,
        v_previous_plan_code, v_plan_code, v_previous_tier_code, v_tier_code,
        CASE WHEN v_status = 'free' THEN 'none' ELSE 'linked' END,
        COALESCE(NULLIF(TRIM(p_reason), ''), 'subscription_observed'), p_sync_source,
        COALESCE(p_observed_at, NOW()), NOW(), p_safe_metadata
    );

    COMMIT;

    SELECT v_subscription_id AS subscription_id,
           (SELECT subscription_ref FROM billing_subscriptions WHERE id = v_subscription_id) AS subscription_ref,
           v_status AS status,
           v_plan_code AS plan_code,
           1 AS applied;
END$$

-- ===================================================================================
-- sp_billing_purchase_event_record
-- Upserts current purchase facts and appends normalized purchase history only.
--
-- Provider events arrive out of order and can be delivered again, so an observation
-- never moves a purchase backwards:
--   unknown             does not replace any known status
--   pending             does not replace paid or anything after it
--   paid                does not replace a refund or a dispute state
--   partially_refunded  does not replace refunded
--   disputed            does not replace dispute_won or dispute_lost
-- A discarded observation is not an error. The status and its timestamps stay as they
-- are, missing provider references are still filled in, and history records it with
-- reason `stale_observation_discarded`. `applied` is 0 for it, and `purchase_status`
-- is always the status stored after the call.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_purchase_event_record$$
CREATE PROCEDURE sp_billing_purchase_event_record(
    IN p_purchase_id VARCHAR(64),
    IN p_history_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_project_id VARCHAR(64),
    IN p_billing_group_id VARCHAR(64),
    IN p_customer_id VARCHAR(64),
    IN p_provider VARCHAR(32),
    IN p_purchase_ref VARCHAR(64),
    IN p_checkout_ref VARCHAR(64),
    IN p_status VARCHAR(32),
    IN p_credit_product_code VARCHAR(64),
    IN p_quantity INT,
    IN p_provider_payment_intent_id_ciphertext LONGBLOB,
    IN p_provider_payment_intent_id_hmac BINARY(32),
    IN p_provider_payment_intent_id_fingerprint CHAR(12),
    IN p_provider_charge_id_ciphertext LONGBLOB,
    IN p_provider_charge_id_hmac BINARY(32),
    IN p_provider_charge_id_fingerprint CHAR(12),
    IN p_provider_ref_key_id VARCHAR(128),
    IN p_observed_at DATETIME,
    IN p_sync_source VARCHAR(32),
    IN p_paid_at DATETIME,
    IN p_refunded_at DATETIME,
    IN p_disputed_at DATETIME,
    IN p_stale_after DATETIME,
    IN p_reason VARCHAR(128),
    IN p_safe_metadata JSON
)
BEGIN
    DECLARE v_purchase_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_status VARCHAR(32) DEFAULT NULL;
    DECLARE v_status VARCHAR(32) DEFAULT 'unknown';
    DECLARE v_stored_status VARCHAR(32) DEFAULT 'unknown';
    DECLARE v_applied BOOLEAN DEFAULT TRUE;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    SET v_status = COALESCE(NULLIF(TRIM(p_status), ''), 'unknown');

    START TRANSACTION;

    -- Lock this purchase's row before the ownership checks read it. A second write of the
    -- same purchase waits here holding nothing, so the two run one after the other.
    -- Checking first would leave both holding a shared lock on the row, each waiting for
    -- the other to release it: a deadlock.
    SELECT status
      INTO v_previous_status
    FROM billing_purchase_events
    WHERE purchase_ref = p_purchase_ref
    LIMIT 1
    FOR UPDATE;

    CALL sp_billing_assert_purchase_scope(p_user_id, p_project_id, p_billing_group_id,
        p_provider, p_customer_id, p_purchase_ref, p_checkout_ref);
    CALL sp_billing_assert_purchase_upsert(p_purchase_id, p_user_id, p_project_id, p_billing_group_id,
        p_provider, p_purchase_ref, p_provider_payment_intent_id_hmac, p_provider_charge_id_hmac);

    SET v_applied = NOT (
        v_previous_status IS NOT NULL AND (
            (v_status = 'unknown' AND v_previous_status <> 'unknown')
            OR (v_status = 'pending' AND v_previous_status IN
                ('paid','partially_refunded','refunded','disputed','dispute_won','dispute_lost'))
            OR (v_status = 'paid' AND v_previous_status IN
                ('partially_refunded','refunded','disputed','dispute_won','dispute_lost'))
            OR (v_status = 'partially_refunded' AND v_previous_status = 'refunded')
            OR (v_status = 'disputed' AND v_previous_status IN ('dispute_won','dispute_lost'))
        )
    );
    SET v_stored_status = IF(v_applied, v_status, v_previous_status);

    INSERT INTO billing_purchase_events (
        id, user_id, project_id, billing_group_id, customer_id, provider, purchase_ref, checkout_ref,
        status, credit_product_code, quantity,
        provider_payment_intent_id_ciphertext, provider_payment_intent_id_hmac,
        provider_payment_intent_id_fingerprint, provider_charge_id_ciphertext,
        provider_charge_id_hmac, provider_charge_id_fingerprint, provider_ref_key_id,
        provider_ref_encryption_alg, paid_at, refunded_at, disputed_at,
        last_synced_at, stale_after, created_at, updated_at, safe_metadata
    ) VALUES (
        p_purchase_id, p_user_id, p_project_id, p_billing_group_id, p_customer_id, p_provider, p_purchase_ref, p_checkout_ref,
        v_stored_status, p_credit_product_code, p_quantity,
        p_provider_payment_intent_id_ciphertext, p_provider_payment_intent_id_hmac,
        p_provider_payment_intent_id_fingerprint, p_provider_charge_id_ciphertext,
        p_provider_charge_id_hmac, p_provider_charge_id_fingerprint, p_provider_ref_key_id,
        CASE WHEN p_provider_payment_intent_id_ciphertext IS NULL AND p_provider_charge_id_ciphertext IS NULL THEN NULL ELSE 'fernet-v1' END,
        IF(v_applied, p_paid_at, NULL), IF(v_applied, p_refunded_at, NULL), IF(v_applied, p_disputed_at, NULL),
        COALESCE(p_observed_at, NOW()),
        p_stale_after, NOW(), NOW(), p_safe_metadata
    ) ON DUPLICATE KEY UPDATE
        status = VALUES(status),
        credit_product_code = COALESCE(VALUES(credit_product_code), credit_product_code),
        quantity = COALESCE(VALUES(quantity), quantity),
        provider_payment_intent_id_ciphertext = COALESCE(VALUES(provider_payment_intent_id_ciphertext), provider_payment_intent_id_ciphertext),
        provider_payment_intent_id_hmac = COALESCE(VALUES(provider_payment_intent_id_hmac), provider_payment_intent_id_hmac),
        provider_payment_intent_id_fingerprint = COALESCE(VALUES(provider_payment_intent_id_fingerprint), provider_payment_intent_id_fingerprint),
        provider_charge_id_ciphertext = COALESCE(VALUES(provider_charge_id_ciphertext), provider_charge_id_ciphertext),
        provider_charge_id_hmac = COALESCE(VALUES(provider_charge_id_hmac), provider_charge_id_hmac),
        provider_charge_id_fingerprint = COALESCE(VALUES(provider_charge_id_fingerprint), provider_charge_id_fingerprint),
        provider_ref_key_id = COALESCE(VALUES(provider_ref_key_id), provider_ref_key_id),
        provider_ref_encryption_alg = COALESCE(VALUES(provider_ref_encryption_alg), provider_ref_encryption_alg),
        paid_at = COALESCE(VALUES(paid_at), paid_at),
        refunded_at = COALESCE(VALUES(refunded_at), refunded_at),
        disputed_at = COALESCE(VALUES(disputed_at), disputed_at),
        last_synced_at = IF(v_applied, VALUES(last_synced_at), last_synced_at),
        stale_after = IF(v_applied, VALUES(stale_after), stale_after),
        safe_metadata = IF(v_applied, COALESCE(VALUES(safe_metadata), safe_metadata), safe_metadata),
        updated_at = NOW();

    SELECT id INTO v_purchase_id
    FROM billing_purchase_events
    WHERE purchase_ref = p_purchase_ref
    LIMIT 1;

    CALL sp_billing_assert_purchase_upsert(p_purchase_id, p_user_id, p_project_id, p_billing_group_id,
        p_provider, p_purchase_ref, p_provider_payment_intent_id_hmac, p_provider_charge_id_hmac);
    CALL sp_billing_assert_purchase_scope(p_user_id, p_project_id, p_billing_group_id,
        p_provider, p_customer_id, p_purchase_ref, p_checkout_ref);

    INSERT INTO billing_purchase_history (
        id, purchase_id, user_id, project_id, billing_group_id, provider, purchase_ref,
        previous_status, new_status, credit_product_code, quantity,
        reason, sync_source, observed_at, created_at, sanitized_metadata
    ) VALUES (
        COALESCE(p_history_id, CONCAT('bph-', REPLACE(UUID(), '-', ''))), v_purchase_id,
        p_user_id, p_project_id, p_billing_group_id, p_provider, p_purchase_ref, v_previous_status, v_stored_status,
        p_credit_product_code, p_quantity,
        IF(v_applied, COALESCE(NULLIF(TRIM(p_reason), ''), 'purchase_observed'), 'stale_observation_discarded'),
        p_sync_source, COALESCE(p_observed_at, NOW()), NOW(),
        IF(v_applied, p_safe_metadata, JSON_SET(
            CASE WHEN JSON_TYPE(p_safe_metadata) = 'OBJECT' THEN p_safe_metadata ELSE JSON_OBJECT() END,
            '$.discarded_status', v_status,
            '$.discarded_reason', COALESCE(NULLIF(TRIM(p_reason), ''), 'purchase_observed')))
    );

    COMMIT;

    SELECT v_purchase_id AS purchase_id,
           p_purchase_ref AS purchase_ref,
           v_stored_status AS purchase_status,
           IF(v_applied, 1, 0) AS applied;
END$$

-- ===================================================================================
-- sp_billing_resolve_event_scope
-- Server-only webhook fallback for events whose object carries no usable user/project
-- metadata: disputes (Stripe never copies metadata onto them), and subscriptions,
-- invoices and charges created before Checkout copied its metadata onto them. Matches,
-- in order, the api.auth checkout ref, then the HMACs of the provider subscription,
-- payment intent, charge, and customer ids against rows api.auth already stored.
-- The price HMAC only adds the catalog labels of that price. Returns at most one row of
-- internal ids, opaque refs, and labels; never provider ciphertext.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_resolve_event_scope$$
CREATE PROCEDURE sp_billing_resolve_event_scope(
    IN p_provider VARCHAR(32),
    IN p_billing_group_id VARCHAR(64),
    IN p_checkout_ref VARCHAR(64),
    IN p_subscription_id_hmac BINARY(32),
    IN p_payment_intent_id_hmac BINARY(32),
    IN p_charge_id_hmac BINARY(32),
    IN p_customer_id_hmac BINARY(32),
    IN p_price_id_hmac BINARY(32),
    IN p_customer_ref VARCHAR(64),
    IN p_subscription_ref VARCHAR(64),
    IN p_purchase_ref VARCHAR(64)
)
proc: BEGIN
    DECLARE v_provider VARCHAR(32) DEFAULT 'stripe';
    DECLARE v_group VARCHAR(64) DEFAULT NULL;
    DECLARE v_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_catalog_plan_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_catalog_tier_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_catalog_tier_name VARCHAR(120) DEFAULT NULL;
    DECLARE v_users INT DEFAULT 0;
    DECLARE v_projects INT DEFAULT 0;
    DECLARE v_customers INT DEFAULT 0;
    DECLARE v_subscriptions INT DEFAULT 0;
    DECLARE v_purchases INT DEFAULT 0;
    DECLARE v_conflicts INT DEFAULT 0;

    SET v_provider = COALESCE(NULLIF(TRIM(p_provider), ''), 'stripe');
    SET v_group = NULLIF(TRIM(p_billing_group_id), '');

    -- Examine ALL matches globally before applying lookup precedence. A ref from
    -- another group must never become a metadata-only miss, or be hidden by a
    -- matching checkout/customer ref earlier in the precedence order.
    SELECT COUNT(DISTINCT user_id), COUNT(DISTINCT project_id), COUNT(DISTINCT customer_id),
           COUNT(DISTINCT subscription_id), COUNT(DISTINCT purchase_id),
           COALESCE(SUM(provider <> v_provider OR (v_group IS NOT NULL AND billing_group_id <> v_group)), 0)
      INTO v_users, v_projects, v_customers, v_subscriptions, v_purchases, v_conflicts
    FROM (
        SELECT ci.user_id, ci.project_id, ci.billing_group_id, ci.provider, ci.customer_id,
               bs.id AS subscription_id, pe.id AS purchase_id
        FROM billing_checkout_intents ci
        LEFT JOIN billing_subscriptions bs ON bs.subscription_ref = ci.subscription_ref
        LEFT JOIN billing_purchase_events pe ON pe.purchase_ref = ci.purchase_ref
        WHERE ci.checkout_ref = p_checkout_ref
        UNION ALL
        SELECT user_id, NULL, billing_group_id, provider, id, NULL, NULL
        FROM billing_customers
        WHERE customer_ref = p_customer_ref
           OR (provider = v_provider AND provider_customer_id_hmac = p_customer_id_hmac)
        UNION ALL
        SELECT user_id, NULL, billing_group_id, provider, customer_id, id, NULL
        FROM billing_subscriptions
        WHERE subscription_ref = p_subscription_ref
           OR (provider = v_provider AND provider_subscription_id_hmac = p_subscription_id_hmac)
        UNION ALL
        SELECT user_id, project_id, billing_group_id, provider, customer_id, NULL, id
        FROM billing_purchase_events
        WHERE purchase_ref = p_purchase_ref
           OR (provider = v_provider AND (provider_payment_intent_id_hmac = p_payment_intent_id_hmac
                                         OR provider_charge_id_hmac = p_charge_id_hmac))
    ) matches;
    IF v_users > 1 OR v_projects > 1 OR v_customers > 1 OR v_subscriptions > 1
       OR v_purchases > 1 OR v_conflicts > 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing event scope conflict';
    END IF;
    IF EXISTS (
        SELECT 1 FROM billing_checkout_intents ci
        LEFT JOIN billing_customers bc ON bc.id = ci.customer_id
          OR (ci.customer_id IS NULL AND bc.user_id = ci.user_id
              AND bc.billing_group_id = ci.billing_group_id AND bc.provider = ci.provider
              AND bc.status IN ('creating','active','stale'))
        LEFT JOIN billing_subscriptions bs ON bs.subscription_ref = ci.subscription_ref
        LEFT JOIN billing_purchase_events pe ON pe.purchase_ref = ci.purchase_ref
        WHERE ci.checkout_ref = p_checkout_ref
          AND ((p_subscription_ref IS NOT NULL AND NOT (ci.subscription_ref <=> p_subscription_ref))
               OR (p_purchase_ref IS NOT NULL AND NOT (ci.purchase_ref <=> p_purchase_ref))
               OR (p_customer_ref IS NOT NULL AND bc.id IS NOT NULL AND bc.customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND bc.id IS NOT NULL
                   AND bc.provider_customer_id_hmac <> p_customer_id_hmac)
               OR (p_subscription_id_hmac IS NOT NULL AND bs.provider_subscription_id_hmac IS NOT NULL
                   AND bs.provider_subscription_id_hmac <> p_subscription_id_hmac)
               OR (p_payment_intent_id_hmac IS NOT NULL AND pe.provider_payment_intent_id_hmac IS NOT NULL
                   AND pe.provider_payment_intent_id_hmac <> p_payment_intent_id_hmac)
               OR (p_charge_id_hmac IS NOT NULL AND pe.provider_charge_id_hmac IS NOT NULL
                   AND pe.provider_charge_id_hmac <> p_charge_id_hmac)
               OR (bc.id IS NOT NULL AND (bc.user_id <> ci.user_id OR bc.billing_group_id <> ci.billing_group_id OR bc.provider <> ci.provider))
               OR (bs.id IS NOT NULL AND (bs.user_id <> ci.user_id OR bs.billing_group_id <> ci.billing_group_id OR bs.provider <> ci.provider))
               OR (pe.id IS NOT NULL AND (pe.user_id <> ci.user_id OR pe.project_id <> ci.project_id
                   OR pe.billing_group_id <> ci.billing_group_id OR pe.provider <> ci.provider)))
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing event checkout reference conflict';
    END IF;
    -- A row found by any reference the event carries must agree with every other
    -- reference it carries. These are locking reads (see the note at the top of this
    -- file), so each one looks rows up by a single key: joined by OR they read, and
    -- lock, whole tables on every webhook. The purchase lookups by provider id name
    -- their index, as the purchase ownership check does.
    IF EXISTS (
        SELECT 1 FROM billing_customers
        WHERE customer_ref = p_customer_ref
          AND ((p_customer_ref IS NOT NULL AND customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND provider_customer_id_hmac <> p_customer_id_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_customers
        WHERE provider = v_provider AND provider_customer_id_hmac = p_customer_id_hmac
          AND ((p_customer_ref IS NOT NULL AND customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND provider_customer_id_hmac <> p_customer_id_hmac))
    ) OR EXISTS (
        SELECT 1 FROM billing_subscriptions bs
        JOIN billing_customers bc ON bc.id = bs.customer_id
        WHERE bs.subscription_ref = p_subscription_ref
          AND ((p_subscription_ref IS NOT NULL AND bs.subscription_ref <> p_subscription_ref)
               OR (p_subscription_id_hmac IS NOT NULL AND bs.provider_subscription_id_hmac IS NOT NULL
                   AND bs.provider_subscription_id_hmac <> p_subscription_id_hmac)
               OR (p_customer_ref IS NOT NULL AND bc.customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND bc.provider_customer_id_hmac <> p_customer_id_hmac)
               OR bc.user_id <> bs.user_id OR bc.billing_group_id <> bs.billing_group_id OR bc.provider <> bs.provider)
    ) OR EXISTS (
        SELECT 1 FROM billing_subscriptions bs
        JOIN billing_customers bc ON bc.id = bs.customer_id
        WHERE bs.provider = v_provider AND bs.provider_subscription_id_hmac = p_subscription_id_hmac
          AND ((p_subscription_ref IS NOT NULL AND bs.subscription_ref <> p_subscription_ref)
               OR (p_subscription_id_hmac IS NOT NULL AND bs.provider_subscription_id_hmac IS NOT NULL
                   AND bs.provider_subscription_id_hmac <> p_subscription_id_hmac)
               OR (p_customer_ref IS NOT NULL AND bc.customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND bc.provider_customer_id_hmac <> p_customer_id_hmac)
               OR bc.user_id <> bs.user_id OR bc.billing_group_id <> bs.billing_group_id OR bc.provider <> bs.provider)
    ) OR EXISTS (
        SELECT 1 FROM billing_purchase_events pe
        LEFT JOIN billing_customers bc ON bc.id = pe.customer_id
        WHERE pe.purchase_ref = p_purchase_ref
          AND ((p_purchase_ref IS NOT NULL AND pe.purchase_ref <> p_purchase_ref)
               OR (p_checkout_ref IS NOT NULL AND pe.checkout_ref IS NOT NULL AND pe.checkout_ref <> p_checkout_ref)
               OR (p_payment_intent_id_hmac IS NOT NULL AND pe.provider_payment_intent_id_hmac IS NOT NULL
                   AND pe.provider_payment_intent_id_hmac <> p_payment_intent_id_hmac)
               OR (p_charge_id_hmac IS NOT NULL AND pe.provider_charge_id_hmac IS NOT NULL
                   AND pe.provider_charge_id_hmac <> p_charge_id_hmac)
               OR (p_customer_ref IS NOT NULL AND bc.id IS NOT NULL AND bc.customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND bc.id IS NOT NULL
                   AND bc.provider_customer_id_hmac <> p_customer_id_hmac)
               OR (bc.id IS NOT NULL AND (bc.user_id <> pe.user_id
                   OR bc.billing_group_id <> pe.billing_group_id OR bc.provider <> pe.provider)))
    ) OR EXISTS (
        SELECT /*+ INDEX(pe idx_billing_purchase_payment_hmac) */ 1
        FROM billing_purchase_events pe
        LEFT JOIN billing_customers bc ON bc.id = pe.customer_id
        WHERE pe.provider = v_provider AND pe.provider_payment_intent_id_hmac = p_payment_intent_id_hmac
          AND ((p_purchase_ref IS NOT NULL AND pe.purchase_ref <> p_purchase_ref)
               OR (p_checkout_ref IS NOT NULL AND pe.checkout_ref IS NOT NULL AND pe.checkout_ref <> p_checkout_ref)
               OR (p_payment_intent_id_hmac IS NOT NULL AND pe.provider_payment_intent_id_hmac IS NOT NULL
                   AND pe.provider_payment_intent_id_hmac <> p_payment_intent_id_hmac)
               OR (p_charge_id_hmac IS NOT NULL AND pe.provider_charge_id_hmac IS NOT NULL
                   AND pe.provider_charge_id_hmac <> p_charge_id_hmac)
               OR (p_customer_ref IS NOT NULL AND bc.id IS NOT NULL AND bc.customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND bc.id IS NOT NULL
                   AND bc.provider_customer_id_hmac <> p_customer_id_hmac)
               OR (bc.id IS NOT NULL AND (bc.user_id <> pe.user_id
                   OR bc.billing_group_id <> pe.billing_group_id OR bc.provider <> pe.provider)))
    ) OR EXISTS (
        SELECT /*+ INDEX(pe idx_billing_purchase_charge_hmac) */ 1
        FROM billing_purchase_events pe
        LEFT JOIN billing_customers bc ON bc.id = pe.customer_id
        WHERE pe.provider = v_provider AND pe.provider_charge_id_hmac = p_charge_id_hmac
          AND ((p_purchase_ref IS NOT NULL AND pe.purchase_ref <> p_purchase_ref)
               OR (p_checkout_ref IS NOT NULL AND pe.checkout_ref IS NOT NULL AND pe.checkout_ref <> p_checkout_ref)
               OR (p_payment_intent_id_hmac IS NOT NULL AND pe.provider_payment_intent_id_hmac IS NOT NULL
                   AND pe.provider_payment_intent_id_hmac <> p_payment_intent_id_hmac)
               OR (p_charge_id_hmac IS NOT NULL AND pe.provider_charge_id_hmac IS NOT NULL
                   AND pe.provider_charge_id_hmac <> p_charge_id_hmac)
               OR (p_customer_ref IS NOT NULL AND bc.id IS NOT NULL AND bc.customer_ref <> p_customer_ref)
               OR (p_customer_id_hmac IS NOT NULL AND bc.id IS NOT NULL
                   AND bc.provider_customer_id_hmac <> p_customer_id_hmac)
               OR (bc.id IS NOT NULL AND (bc.user_id <> pe.user_id
                   OR bc.billing_group_id <> pe.billing_group_id OR bc.provider <> pe.provider)))
    ) OR EXISTS (
        SELECT 1 FROM billing_catalog_items
        WHERE provider = v_provider AND provider_price_id_hmac = p_price_id_hmac
          AND v_group IS NOT NULL AND billing_group_id <> v_group
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing event reference conflict';
    END IF;

    IF p_price_id_hmac IS NOT NULL THEN
        SELECT plan_code, tier_code, tier_name
          INTO v_catalog_plan_code, v_catalog_tier_code, v_catalog_tier_name
        FROM billing_catalog_items
        WHERE provider = v_provider
          AND provider_price_id_fingerprint = LOWER(LEFT(HEX(p_price_id_hmac), 12))
          AND provider_price_id_hmac = p_price_id_hmac
          AND item_type = 'subscription_plan'
          AND (v_group IS NULL OR billing_group_id = v_group)
        ORDER BY active DESC, COALESCE(updated_at, created_at) DESC
        LIMIT 1;
    END IF;

    IF NULLIF(TRIM(p_checkout_ref), '') IS NOT NULL THEN
        SELECT id INTO v_id
        FROM billing_checkout_intents
        WHERE checkout_ref = p_checkout_ref
          AND provider = v_provider
          AND (v_group IS NULL OR billing_group_id = v_group)
        LIMIT 1;
        IF v_id IS NOT NULL THEN
            SELECT 'checkout_ref' AS matched_by,
                   bci.user_id, bci.project_id, bci.billing_group_id,
                   bci.provider,
                   (SELECT user_hash FROM v_users WHERE id = bci.user_id) AS user_hash,
                   (SELECT project_hash FROM projects WHERE id = bci.project_id) AS project_hash,
                   TRUE AS historical_checkout_verified, bci.project_id AS checkout_project_id,
                   bc.id AS customer_id, bc.customer_ref,
                   bs.id AS subscription_id,
                   COALESCE(bs.subscription_ref, bci.subscription_ref) AS subscription_ref,
                   bs.status AS subscription_status,
                   bpe.id AS purchase_id,
                   COALESCE(bpe.purchase_ref, bci.purchase_ref) AS purchase_ref,
                   bpe.status AS purchase_status,
                   bci.checkout_ref, bci.intent_type,
                   bci.plan_code, bci.tier_code, bci.tier_name,
                   bci.credit_product_code, bci.quantity,
                   v_catalog_plan_code AS catalog_plan_code,
                   v_catalog_tier_code AS catalog_tier_code,
                   v_catalog_tier_name AS catalog_tier_name
            FROM billing_checkout_intents bci
            LEFT JOIN billing_customers bc
              ON bc.id = bci.customer_id
              OR (bci.customer_id IS NULL AND bc.user_id = bci.user_id
                  AND bc.billing_group_id = bci.billing_group_id AND bc.provider = bci.provider
                  AND bc.status IN ('creating','active','stale'))
            LEFT JOIN billing_subscriptions bs ON bs.subscription_ref = bci.subscription_ref
            LEFT JOIN billing_purchase_events bpe ON bpe.purchase_ref = bci.purchase_ref
            WHERE bci.id = v_id
            LIMIT 1;
            LEAVE proc;
        END IF;
    END IF;

    IF p_subscription_id_hmac IS NOT NULL OR p_subscription_ref IS NOT NULL THEN
        SELECT id INTO v_id
        FROM billing_subscriptions
        WHERE provider = v_provider
          AND (provider_subscription_id_hmac = p_subscription_id_hmac OR subscription_ref = p_subscription_ref)
          AND (v_group IS NULL OR billing_group_id = v_group)
        LIMIT 1;
        IF v_id IS NOT NULL THEN
            SELECT 'subscription' AS matched_by,
                   bs.user_id, NULL AS project_id, bs.billing_group_id,
                   bs.provider,
                   (SELECT user_hash FROM v_users WHERE id = bs.user_id) AS user_hash,
                   NULL AS project_hash,
                   (SELECT COUNT(DISTINCT ci.project_id) = 1 FROM billing_checkout_intents ci
                    WHERE ci.subscription_ref = bs.subscription_ref AND ci.user_id = bs.user_id
                      AND ci.billing_group_id = bs.billing_group_id AND ci.provider = bs.provider
                      AND ci.intent_type = 'subscription') AS historical_checkout_verified,
                   (SELECT MIN(ci.project_id) FROM billing_checkout_intents ci
                    WHERE ci.subscription_ref = bs.subscription_ref AND ci.user_id = bs.user_id
                      AND ci.billing_group_id = bs.billing_group_id AND ci.provider = bs.provider
                      AND ci.intent_type = 'subscription') AS checkout_project_id,
                   bs.customer_id, bc.customer_ref,
                   bs.id AS subscription_id, bs.subscription_ref, bs.status AS subscription_status,
                   NULL AS purchase_id, NULL AS purchase_ref, NULL AS purchase_status,
                   NULL AS checkout_ref, 'subscription' AS intent_type,
                   bs.plan_code, bs.tier_code, bs.tier_name,
                   NULL AS credit_product_code, NULL AS quantity,
                   v_catalog_plan_code AS catalog_plan_code,
                   v_catalog_tier_code AS catalog_tier_code,
                   v_catalog_tier_name AS catalog_tier_name
            FROM billing_subscriptions bs
            LEFT JOIN billing_customers bc ON bc.id = bs.customer_id
            WHERE bs.id = v_id
            LIMIT 1;
            LEAVE proc;
        END IF;
    END IF;

    IF p_payment_intent_id_hmac IS NOT NULL OR p_charge_id_hmac IS NOT NULL OR p_purchase_ref IS NOT NULL THEN
        SELECT id INTO v_id
        FROM billing_purchase_events
        WHERE provider = v_provider
          AND (
                purchase_ref = p_purchase_ref
             OR
                (p_payment_intent_id_hmac IS NOT NULL
                 AND provider_payment_intent_id_fingerprint = LOWER(LEFT(HEX(p_payment_intent_id_hmac), 12))
                 AND provider_payment_intent_id_hmac = p_payment_intent_id_hmac)
             OR (p_charge_id_hmac IS NOT NULL
                 AND provider_charge_id_fingerprint = LOWER(LEFT(HEX(p_charge_id_hmac), 12))
                 AND provider_charge_id_hmac = p_charge_id_hmac)
          )
          AND (v_group IS NULL OR billing_group_id = v_group)
        ORDER BY COALESCE(updated_at, created_at) DESC
        LIMIT 1;
        IF v_id IS NOT NULL THEN
            SELECT 'purchase' AS matched_by,
                   bpe.user_id, bpe.project_id, bpe.billing_group_id,
                   bpe.provider,
                   (SELECT user_hash FROM v_users WHERE id = bpe.user_id) AS user_hash,
                   (SELECT project_hash FROM projects WHERE id = bpe.project_id) AS project_hash,
                   EXISTS (SELECT 1 FROM billing_checkout_intents ci
                           WHERE ci.purchase_ref = bpe.purchase_ref AND ci.user_id = bpe.user_id
                             AND ci.project_id = bpe.project_id AND ci.billing_group_id = bpe.billing_group_id
                             AND ci.provider = bpe.provider AND ci.intent_type = 'credit_purchase'
                             AND (bpe.checkout_ref IS NULL OR ci.checkout_ref = bpe.checkout_ref)) AS historical_checkout_verified,
                   bpe.project_id AS checkout_project_id,
                   bpe.customer_id, bc.customer_ref,
                   NULL AS subscription_id, NULL AS subscription_ref, NULL AS subscription_status,
                   bpe.id AS purchase_id, bpe.purchase_ref, bpe.status AS purchase_status,
                   bpe.checkout_ref, 'credit_purchase' AS intent_type,
                   NULL AS plan_code, NULL AS tier_code, NULL AS tier_name,
                   bpe.credit_product_code, bpe.quantity,
                   v_catalog_plan_code AS catalog_plan_code,
                   v_catalog_tier_code AS catalog_tier_code,
                   v_catalog_tier_name AS catalog_tier_name
            FROM billing_purchase_events bpe
            LEFT JOIN billing_customers bc ON bc.id = bpe.customer_id
            WHERE bpe.id = v_id
            LIMIT 1;
            LEAVE proc;
        END IF;
    END IF;

    IF p_customer_id_hmac IS NOT NULL OR p_customer_ref IS NOT NULL THEN
        SELECT id INTO v_id
        FROM billing_customers
        WHERE provider = v_provider
          AND (provider_customer_id_hmac = p_customer_id_hmac OR customer_ref = p_customer_ref)
          AND (v_group IS NULL OR billing_group_id = v_group)
        LIMIT 1;
        IF v_id IS NOT NULL THEN
            SELECT 'customer' AS matched_by,
                   bc.user_id, NULL AS project_id, bc.billing_group_id,
                   bc.provider,
                   (SELECT user_hash FROM v_users WHERE id = bc.user_id) AS user_hash,
                   NULL AS project_hash,
                   FALSE AS historical_checkout_verified, NULL AS checkout_project_id,
                   bc.id AS customer_id, bc.customer_ref,
                   NULL AS subscription_id, NULL AS subscription_ref, NULL AS subscription_status,
                   NULL AS purchase_id, NULL AS purchase_ref, NULL AS purchase_status,
                   NULL AS checkout_ref, NULL AS intent_type,
                   NULL AS plan_code, NULL AS tier_code, NULL AS tier_name,
                   NULL AS credit_product_code, NULL AS quantity,
                   v_catalog_plan_code AS catalog_plan_code,
                   v_catalog_tier_code AS catalog_tier_code,
                   v_catalog_tier_name AS catalog_tier_name
            FROM billing_customers bc
            WHERE bc.id = v_id
            LIMIT 1;
            LEAVE proc;
        END IF;
    END IF;
END$$

-- ===================================================================================
-- sp_billing_get_sync_context
-- Server-only read for the billing sync worker. Given a job's purchase or subscription
-- id, or only its user and billing group (a resync requested through the S2S route),
-- returns the encrypted provider refs to fetch from Stripe and the local identity to
-- write the fetched facts back under. A user-level request resolves the subscription
-- the current entitlement points at (else the latest one) and the user's customer.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_get_sync_context$$
CREATE PROCEDURE sp_billing_get_sync_context(
    IN p_provider VARCHAR(32),
    IN p_user_id VARCHAR(64),
    IN p_billing_group_id VARCHAR(64),
    IN p_subscription_id VARCHAR(64),
    IN p_purchase_id VARCHAR(64)
)
BEGIN
    DECLARE v_provider VARCHAR(32) DEFAULT 'stripe';
    DECLARE v_user_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_group VARCHAR(64) DEFAULT NULL;
    DECLARE v_subscription_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_purchase_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_customer_id VARCHAR(64) DEFAULT NULL;

    SET v_provider = COALESCE(NULLIF(TRIM(p_provider), ''), 'stripe');
    SET v_user_id = NULLIF(TRIM(p_user_id), '');
    SET v_group = NULLIF(TRIM(p_billing_group_id), '');

    IF NULLIF(TRIM(p_purchase_id), '') IS NOT NULL THEN
        SELECT id, user_id, billing_group_id, customer_id
          INTO v_purchase_id, v_user_id, v_group, v_customer_id
        FROM billing_purchase_events
        WHERE id = p_purchase_id
          AND provider = v_provider
        LIMIT 1;
    END IF;

    IF NULLIF(TRIM(p_subscription_id), '') IS NOT NULL THEN
        SELECT id, user_id, billing_group_id, customer_id
          INTO v_subscription_id, v_user_id, v_group, v_customer_id
        FROM billing_subscriptions
        WHERE id = p_subscription_id
          AND provider = v_provider
        LIMIT 1;
    ELSEIF v_purchase_id IS NULL AND v_user_id IS NOT NULL AND v_group IS NOT NULL THEN
        SELECT subscription_id INTO v_subscription_id
        FROM billing_entitlements_current
        WHERE user_id = v_user_id
          AND billing_group_id = v_group
          AND provider = v_provider
        LIMIT 1;
        IF v_subscription_id IS NULL THEN
            SELECT id INTO v_subscription_id
            FROM billing_subscriptions
            WHERE user_id = v_user_id
              AND billing_group_id = v_group
              AND provider = v_provider
            ORDER BY COALESCE(updated_at, created_at) DESC
            LIMIT 1;
        END IF;
    END IF;

    IF v_customer_id IS NULL AND v_user_id IS NOT NULL AND v_group IS NOT NULL THEN
        SELECT id INTO v_customer_id
        FROM billing_customers
        WHERE user_id = v_user_id
          AND billing_group_id = v_group
          AND provider = v_provider
          AND status IN ('creating','active','stale')
        LIMIT 1;
    END IF;

    SELECT v_user_id AS user_id,
           v_group AS billing_group_id,
           bpe.project_id,
           bc.id AS customer_id,
           bc.customer_ref,
           bc.provider_customer_id_ciphertext,
           bc.provider_ref_key_id AS customer_provider_ref_key_id,
           bs.id AS subscription_id,
           bs.subscription_ref,
           bs.status AS subscription_status,
           bs.plan_code AS subscription_plan_code,
           bs.tier_code AS subscription_tier_code,
           bs.tier_name AS subscription_tier_name,
           bs.provider_subscription_id_ciphertext,
           bs.provider_ref_key_id AS subscription_provider_ref_key_id,
           bpe.id AS purchase_id,
           bpe.purchase_ref,
           bpe.checkout_ref,
           bpe.status AS purchase_status,
           bpe.credit_product_code,
           bpe.quantity,
           bpe.provider_payment_intent_id_ciphertext,
           bpe.provider_charge_id_ciphertext,
           bpe.provider_ref_key_id AS purchase_provider_ref_key_id
    FROM (SELECT 1 AS anchor) s
    LEFT JOIN billing_customers bc ON bc.id = v_customer_id
    LEFT JOIN billing_subscriptions bs ON bs.id = v_subscription_id
    LEFT JOIN billing_purchase_events bpe ON bpe.id = v_purchase_id;
END$$

-- ===================================================================================
-- sp_billing_sync_job_enqueue / claim / complete
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_sync_job_enqueue$$
CREATE PROCEDURE sp_billing_sync_job_enqueue(
    IN p_job_id VARCHAR(64),
    IN p_provider VARCHAR(32),
    IN p_job_type VARCHAR(32),
    IN p_user_id VARCHAR(64),
    IN p_project_id VARCHAR(64),
    IN p_billing_group_id VARCHAR(64),
    IN p_customer_id VARCHAR(64),
    IN p_subscription_id VARCHAR(64),
    IN p_purchase_id VARCHAR(64),
    IN p_dedupe_key_hmac BINARY(32),
    IN p_priority TINYINT,
    IN p_not_before DATETIME,
    IN p_source VARCHAR(32),
    IN p_sanitized_metadata JSON
)
BEGIN
    IF p_dedupe_key_hmac IS NULL OR OCTET_LENGTH(p_dedupe_key_hmac) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Billing sync dedupe HMAC must be 32 bytes';
    END IF;

    INSERT INTO billing_sync_jobs (
        id, provider, job_type, user_id, project_id, billing_group_id, customer_id, subscription_id,
        purchase_id, dedupe_key_hmac, status, priority, not_before, attempts,
        max_attempts, source, created_at, updated_at, sanitized_metadata
    ) VALUES (
        p_job_id, p_provider, p_job_type, p_user_id, p_project_id, p_billing_group_id, p_customer_id, p_subscription_id,
        p_purchase_id, p_dedupe_key_hmac, 'pending', COALESCE(p_priority, 5),
        COALESCE(p_not_before, NOW()), 0, 8, p_source, NOW(), NOW(), p_sanitized_metadata
    ) ON DUPLICATE KEY UPDATE
        not_before = LEAST(not_before, COALESCE(VALUES(not_before), not_before)),
        priority = LEAST(priority, VALUES(priority)),
        sanitized_metadata = COALESCE(VALUES(sanitized_metadata), sanitized_metadata),
        updated_at = NOW();

    SELECT id AS job_id,
           status AS job_status
    FROM billing_sync_jobs
    WHERE provider = p_provider
      AND dedupe_key_hmac = p_dedupe_key_hmac
      AND status IN ('pending','running','retry')
    LIMIT 1;
END$$

DROP PROCEDURE IF EXISTS sp_billing_sync_job_claim$$
CREATE PROCEDURE sp_billing_sync_job_claim(
    IN p_worker_id VARCHAR(128),
    IN p_limit INT,
    IN p_lease_seconds INT
)
BEGIN
    START TRANSACTION;

    DROP TEMPORARY TABLE IF EXISTS tmp_billing_sync_claim_ids;
    CREATE TEMPORARY TABLE tmp_billing_sync_claim_ids (id VARCHAR(64) NOT NULL PRIMARY KEY) ENGINE=MEMORY;

    -- A job of a group whose sync capability is off is not claimed: it waits, attempts
    -- untouched, until the group's sync is turned on again. A job without a group is
    -- claimed so the worker can close it. The subquery takes no locks.
    INSERT INTO tmp_billing_sync_claim_ids (id)
    SELECT bsj.id
    FROM billing_sync_jobs bsj
    WHERE ((bsj.status IN ('pending','retry') AND bsj.not_before <= NOW())
           OR (bsj.status = 'running' AND bsj.lease_until IS NOT NULL AND bsj.lease_until < NOW()))
      AND (bsj.billing_group_id IS NULL
           OR EXISTS (SELECT 1 FROM billing_groups bg
                      WHERE bg.id = bsj.billing_group_id AND bg.sync_enabled = TRUE))
    ORDER BY bsj.priority ASC, bsj.created_at ASC
    LIMIT p_limit
    FOR UPDATE OF bsj SKIP LOCKED;

    UPDATE billing_sync_jobs bsj
    JOIN tmp_billing_sync_claim_ids tmp ON tmp.id = bsj.id
    SET bsj.status = 'running',
        bsj.claimed_by = p_worker_id,
        bsj.claimed_at = NOW(),
        bsj.lease_until = DATE_ADD(NOW(), INTERVAL p_lease_seconds SECOND),
        bsj.attempts = bsj.attempts + 1,
        bsj.updated_at = NOW();

    COMMIT;

    SELECT bsj.*
    FROM billing_sync_jobs bsj
    JOIN tmp_billing_sync_claim_ids tmp ON tmp.id = bsj.id
    ORDER BY bsj.priority ASC, bsj.created_at ASC;

    DROP TEMPORARY TABLE IF EXISTS tmp_billing_sync_claim_ids;
END$$

DROP PROCEDURE IF EXISTS sp_billing_sync_job_complete$$
CREATE PROCEDURE sp_billing_sync_job_complete(
    IN p_job_id VARCHAR(64),
    IN p_status VARCHAR(32),
    IN p_retry_after_seconds INT,
    IN p_last_error_redacted TEXT
)
BEGIN
    UPDATE billing_sync_jobs
    SET status = p_status,
        completed_at = CASE WHEN p_status IN ('completed','failed','cancelled') THEN NOW() ELSE completed_at END,
        not_before = CASE WHEN p_status = 'retry' THEN DATE_ADD(NOW(), INTERVAL COALESCE(p_retry_after_seconds, 60) SECOND) ELSE not_before END,
        last_error_redacted = p_last_error_redacted,
        claimed_by = CASE WHEN p_status IN ('pending','retry','completed','failed','cancelled') THEN NULL ELSE claimed_by END,
        lease_until = CASE WHEN p_status IN ('pending','retry','completed','failed','cancelled') THEN NULL ELSE lease_until END,
        updated_at = NOW()
    WHERE id = p_job_id;

    SELECT p_job_id AS job_id, p_status AS job_status;
END$$

-- ===================================================================================
-- sp_billing_retention_purge
-- Purges bounded webhook/quarantine artifacts only. Normalized histories are preserved.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_billing_retention_purge$$
CREATE PROCEDURE sp_billing_retention_purge()
BEGIN
    DECLARE v_webhook_rows INT DEFAULT 0;
    DECLARE v_raw_rows INT DEFAULT 0;

    DELETE FROM billing_webhook_deliveries
    WHERE expires_at <= NOW()
       OR received_at <= DATE_SUB(NOW(), INTERVAL 90 DAY);
    SET v_webhook_rows = ROW_COUNT();

    UPDATE billing_raw_payload_quarantine
    SET payload_ciphertext = '',
        purged_at = NOW(),
        sanitized_metadata = JSON_OBJECT('retention', 'purged')
    WHERE purged_at IS NULL
      AND (purge_at <= NOW() OR received_at <= DATE_SUB(NOW(), INTERVAL 30 DAY));
    SET v_raw_rows = ROW_COUNT();

    SELECT v_webhook_rows AS webhook_delivery_rows_purged_after_90d,
           v_raw_rows AS raw_payload_quarantine_rows_purged_after_max_30d,
           'billing_entitlement_history_and_billing_purchase_history_preserved_indefinitely' AS history_retention_status;
END$$

DELIMITER ;

-- ===================================================================================
-- BILLING PROVIDER FACT PROCEDURES COMPLETE
-- ===================================================================================
SELECT 'Billing provider fact stored procedures created!' AS status,
       '23 procedures for ownership validation, scope resolution, free-default reads, session plan projection, checkout idempotency, customers, webhooks, webhook/sync ref resolution, normalized facts, sync jobs, and retention' AS details;
