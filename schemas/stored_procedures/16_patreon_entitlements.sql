-- ===================================================================================
-- Patreon Account Link, Entitlement, Webhook, Sync, and Retention Procedures
-- ===================================================================================
-- Patreon procedures operate on HMAC/fingerprint identifiers supplied by application
-- code. They never issue local sessions, never mutate JWT/session/refresh-token state,
-- and never store per-user Patreon token material. Public routes must still enforce
-- authentication, recent local reauth, rate limits, and generic errors.
-- ===================================================================================

USE magic_auth;

SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;
SET character_set_client = utf8mb4;
SET character_set_connection = utf8mb4;
SET character_set_results = utf8mb4;
SET collation_connection = utf8mb4_unicode_ci;

-- One row per active local user with Patreon history. Match the current account
-- before looking at the tier. An interrupted activation still has an account.
CREATE OR REPLACE VIEW v_patreon_effective_entitlements AS
SELECT s.user_id, 'patreon' AS external_source, s.link_status, s.entitlement_status,
       CASE WHEN s.expose_level THEN s.plan_code ELSE 'free' END AS plan_code,
       CASE WHEN s.expose_level THEN s.tier_code END AS tier_code,
       CASE WHEN s.expose_level THEN s.tier_name END AS tier_name,
       CASE WHEN s.expose_level THEN s.next_renewal_at END AS next_renewal_at,
       CASE WHEN s.expose_level THEN s.grace_period_until END AS grace_period_until,
       s.last_synced_at, s.stale_after, s.classification_version,
       s.created_at, s.updated_at, s.missing_projection
FROM (
    SELECT e.user_id, e.status AS link_status,
           (e.status = 'linked' AND c.id IS NULL) AS missing_projection,
           CASE
               WHEN e.status = 'revoked' THEN 'revoked'
               WHEN e.status <> 'linked' THEN 'free'
               WHEN c.id IS NULL THEN 'pending'
               WHEN c.entitlement_status = 'active' THEN
                   CASE
                       WHEN m.id IS NULL OR m.status <> 'active'
                         OR c.last_synced_at IS NULL OR c.last_synced_at > UTC_TIMESTAMP()
                         OR c.stale_after IS NULL OR c.stale_after <= c.last_synced_at
                         OR NULLIF(TRIM(c.tier_code), '') IS NULL
                         OR pc.id IS NULL THEN 'pending'
                       WHEN c.stale_after <= UTC_TIMESTAMP() THEN 'stale'
                       ELSE 'active'
                   END
               ELSE c.entitlement_status
           END AS entitlement_status,
           -- A pending/stale tier is historical. Never expose another membership's data.
           (m.id IS NOT NULL AND c.entitlement_status IN ('active','pending','stale')) AS expose_level,
           c.plan_code, c.tier_code, c.tier_name, c.next_renewal_at, c.grace_period_until,
           c.last_synced_at, c.stale_after, COALESCE(c.classification_version, 1) AS classification_version,
           e.linked_at AS created_at, COALESCE(c.updated_at, e.unlinked_at, e.linked_at) AS updated_at
    FROM user_external_accounts e
    JOIN users owner ON owner.id = e.user_id AND owner.is_active = TRUE
    LEFT JOIN patreon_entitlements_current c
        ON e.status = 'linked' AND c.user_id = e.user_id AND c.external_account_id = e.id
       AND c.link_status IN ('linked','stale')
    LEFT JOIN patreon_memberships m
        ON m.id = c.membership_id AND m.user_id = e.user_id AND m.external_account_id = e.id
       AND m.status IN ('active','pending','proof_required','stale')
    -- Keep the catalog check outside the SELECT list. This lets MySQL merge
    -- the view and push a single-user lookup down to the account index.
    LEFT JOIN patreon_campaigns pc
        ON pc.id = m.campaign_id AND pc.enabled = TRUE AND pc.status = 'enabled'
       AND EXISTS (
           SELECT 1 FROM patreon_tier_map t
           WHERE t.campaign_id = m.campaign_id AND t.active = TRUE
             AND t.effective_from <= UTC_TIMESTAMP()
             AND (t.effective_until IS NULL OR t.effective_until > UTC_TIMESTAMP())
             AND t.tier_code = c.tier_code AND t.plan_code = c.plan_code
       )
    WHERE e.provider = 'patreon' AND e.identity_namespace = 'patreon'
      AND (e.status = 'linked' OR (
          NOT EXISTS (SELECT 1 FROM user_external_accounts live
                      WHERE live.active_user_namespace = CONCAT(e.user_id, ':patreon'))
          AND e.id = (SELECT h.id FROM user_external_accounts h
                      WHERE h.user_id = e.user_id AND h.provider = 'patreon'
                        AND h.identity_namespace = 'patreon' AND h.status IN ('unlinked','revoked')
                      ORDER BY h.unlinked_at DESC, h.id DESC LIMIT 1)
      ))
) s;

DELIMITER $$

-- ===================================================================================
-- sp_patreon_proof_create
-- Creates a hash-only Patreon email-loop proof and durable email outbox message using
-- purpose/template `patreon_link_proof`. Does not touch local email activation tokens.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_proof_create$$
CREATE PROCEDURE sp_patreon_proof_create(
    IN p_proof_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_campaign_id VARCHAR(64),
    IN p_patreon_user_id_hash BINARY(32),
    IN p_patreon_user_id_fingerprint CHAR(12),
    IN p_member_id_hash BINARY(32),
    IN p_member_id_fingerprint CHAR(12),
    IN p_proof_email_hash BINARY(32),
    IN p_proof_email_masked VARCHAR(255),
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_token_fingerprint CHAR(12),
    IN p_proof_ttl_seconds INT,
    IN p_email_message_id VARCHAR(64),
    IN p_recipient_email VARCHAR(255),
    IN p_delivery_hash BINARY(32),
    IN p_provider VARCHAR(50),
    IN p_provider_idempotency_key VARCHAR(128),
    IN p_render_payload_ciphertext LONGBLOB,
    IN p_created_ip_hash BINARY(32),
    IN p_created_user_agent_hash BINARY(32),
    IN p_metadata JSON
)
BEGIN
    DECLARE v_proof_expires_at DATETIME;
    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    IF p_token_hash IS NULL OR OCTET_LENGTH(p_token_hash) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon proof token hash must be 32 bytes';
    END IF;

    IF p_proof_email_hash IS NULL OR OCTET_LENGTH(p_proof_email_hash) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon proof email hash must be 32 bytes';
    END IF;

    SET v_proof_expires_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_proof_ttl_seconds SECOND);
    IF v_proof_expires_at IS NULL OR v_proof_expires_at <= UTC_TIMESTAMP() THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon proof expiry must be in the future';
    END IF;

    START TRANSACTION;

    CALL sp_email_lock_recipient(p_delivery_hash,v_blocked);
    IF v_blocked THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Email recipient unavailable';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_user_id AND is_active = TRUE FOR UPDATE) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon proof user is not active';
    END IF;

    UPDATE patreon_link_proofs SET status='revoked', updated_at=UTC_TIMESTAMP()
    WHERE user_id=p_user_id AND campaign_id <=> p_campaign_id AND status='pending';
    SET v_proof_expires_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_proof_ttl_seconds SECOND);
    -- The outbox message goes first: patreon_link_proofs.email_message_id references it.
    INSERT INTO email_messages (
        id, user_id, user_email_id, token_id, purpose, template_code,
        recipient_email, recipient_hash, recipient_masked, provider,
        provider_idempotency_key, status, priority, attempt_count, max_attempts,
        next_attempt_at, render_payload_ciphertext, payload_purge_at, created_at, updated_at
    ) VALUES (
        p_email_message_id, p_user_id, NULL, NULL, 'patreon_link_proof', 'patreon_link_proof',
        p_recipient_email, p_delivery_hash, p_proof_email_masked, p_provider,
        p_provider_idempotency_key, 'pending', 4, 0, 8,
        UTC_TIMESTAMP(), p_render_payload_ciphertext, LEAST(DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY), DATE_ADD(v_proof_expires_at, INTERVAL 24 HOUR)), UTC_TIMESTAMP(), UTC_TIMESTAMP()
    );

    INSERT INTO patreon_link_proofs (
        id, user_id, campaign_id, patreon_user_id_hash, patreon_user_id_fingerprint,
        member_id_hash, member_id_fingerprint, proof_email_hash, delivery_hash, proof_email_masked,
        lookup_id, token_hash, token_fingerprint, status, attempts, max_attempts,
        expires_at, purge_after_at, created_ip_hash, created_user_agent_hash,
        email_message_id, created_at, updated_at, metadata
    ) VALUES (
        p_proof_id, p_user_id, p_campaign_id, p_patreon_user_id_hash, p_patreon_user_id_fingerprint,
        p_member_id_hash, p_member_id_fingerprint, p_proof_email_hash, p_delivery_hash, p_proof_email_masked,
        p_lookup_id, p_token_hash, p_token_fingerprint, 'pending', 0, 8,
        v_proof_expires_at, DATE_ADD(v_proof_expires_at, INTERVAL 24 HOUR), p_created_ip_hash,
        p_created_user_agent_hash, p_email_message_id, UTC_TIMESTAMP(), UTC_TIMESTAMP(), p_metadata
    );

    COMMIT;

    SELECT p_proof_id AS proof_id,
           p_email_message_id AS email_message_id,
           'proof_enqueued' AS lifecycle_status;
END$$

-- ===================================================================================
-- sp_patreon_proof_consume
-- Verify the code, create its account, publish pending and schedule recovery
-- under a single owner. There is no standalone creation path from a subject hash.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_proof_consume$$
DROP PROCEDURE IF EXISTS sp_patreon_proof_consume_v2$$
DROP PROCEDURE IF EXISTS sp_patreon_proof_consume_v3$$
CREATE PROCEDURE sp_patreon_proof_consume_v3(
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_consumed_ip_hash BINARY(32),
    IN p_consumed_user_agent_hash BINARY(32),
    IN p_user_id VARCHAR(64),
    IN p_max_attempts INT
)
BEGIN
    DECLARE v_external_id VARCHAR(64);
    DECLARE v_membership_id VARCHAR(64);
    DECLARE v_recovery_id VARCHAR(64);
    DECLARE v_version BIGINT UNSIGNED;
    DECLARE v_proof_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_user_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_stored_hash BINARY(32) DEFAULT NULL;
    DECLARE v_status VARCHAR(32) DEFAULT NULL;
    DECLARE v_expires_at DATETIME DEFAULT NULL;
    DECLARE v_attempts INT DEFAULT 0;
    DECLARE v_max_attempts INT DEFAULT 8;
    DECLARE v_result VARCHAR(64) DEFAULT 'not_found';
    DECLARE v_campaign_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_patreon_user_id_hash BINARY(32) DEFAULT NULL;
    DECLARE v_patreon_user_id_fingerprint CHAR(12) DEFAULT NULL;
    DECLARE v_member_id_hash BINARY(32) DEFAULT NULL;
    DECLARE v_member_id_fingerprint CHAR(12) DEFAULT NULL;
    DECLARE v_proof_email_hash BINARY(32) DEFAULT NULL;
    DECLARE v_proof_email_masked VARCHAR(255) DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    IF p_user_id IS NULL OR NOT EXISTS (
        SELECT 1 FROM users WHERE id = p_user_id AND is_active = TRUE AND user_type = 'consumer' FOR UPDATE
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon proof requires an active consumer';
    END IF;

    SELECT id, user_id, token_hash, status, expires_at, attempts, max_attempts,
           campaign_id, patreon_user_id_hash, patreon_user_id_fingerprint,
           member_id_hash, member_id_fingerprint, proof_email_hash, proof_email_masked
      INTO v_proof_id, v_user_id, v_stored_hash, v_status, v_expires_at, v_attempts, v_max_attempts,
           v_campaign_id, v_patreon_user_id_hash, v_patreon_user_id_fingerprint,
           v_member_id_hash, v_member_id_fingerprint, v_proof_email_hash, v_proof_email_masked
    FROM patreon_link_proofs
    WHERE lookup_id = p_lookup_id
      AND user_id = p_user_id
    LIMIT 1
    FOR UPDATE;

    IF v_proof_id IS NULL THEN
        SET v_result = 'not_found';
    ELSEIF v_status <> 'pending' THEN
        -- A proof is single-use: a replay must never look like a fresh consumption.
        SET v_result = CASE WHEN v_status = 'consumed' THEN 'already_consumed' ELSE v_status END;
    ELSEIF p_token_hash IS NULL OR v_stored_hash <> p_token_hash THEN
        UPDATE patreon_link_proofs
        SET attempts = attempts + 1,
            status = CASE WHEN attempts >= max_attempts THEN 'blocked' ELSE status END,
            updated_at = UTC_TIMESTAMP()
        WHERE id = v_proof_id;
        SET v_result = 'invalid';
    ELSEIF v_expires_at <= UTC_TIMESTAMP() THEN
        UPDATE patreon_link_proofs
        SET status = 'expired', updated_at = UTC_TIMESTAMP()
        WHERE id = v_proof_id;
        SET v_result = 'expired';
    ELSE
        UPDATE patreon_link_proofs
        SET status = 'consumed',
            consumed_at = UTC_TIMESTAMP(),
            consumed_ip_hash = p_consumed_ip_hash,
            consumed_user_agent_hash = p_consumed_user_agent_hash,
            attempts = attempts + 1,
            updated_at = UTC_TIMESTAMP()
        WHERE id = v_proof_id;
        SET v_result = 'consumed';
    END IF;

    IF v_result = 'consumed' THEN
        IF v_campaign_id IS NULL OR v_member_id_hash IS NULL OR v_patreon_user_id_hash IS NULL THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Incomplete Patreon proof context';
        END IF;
        -- Expected conflicts consume the one-use proof but disclose no identity.
        IF EXISTS (SELECT 1 FROM user_external_accounts
                   WHERE active_user_namespace = CONCAT(p_user_id, ':patreon') FOR UPDATE)
           OR EXISTS (SELECT 1 FROM user_external_accounts
                      WHERE identity_namespace = 'patreon' AND active_provider_sub_hash = v_patreon_user_id_hash FOR UPDATE)
           OR EXISTS (SELECT 1 FROM patreon_memberships
                      WHERE campaign_id = v_campaign_id AND active_member_hash = v_member_id_hash FOR UPDATE) THEN
            SET v_result = 'conflict';
        ELSE
            SET v_external_id = CONCAT('uea-', REPLACE(UUID(), '-', ''));
            SET v_membership_id = CONCAT('pmem-', REPLACE(UUID(), '-', ''));
            INSERT INTO user_external_accounts (
                id, user_id, provider, provider_sub_hash, provider_sub_fingerprint,
                provider_email_hash, provider_email_masked, provider_email_verified_at_link,
                status, linked_at, linked_by, metadata
            ) VALUES (
                v_external_id, p_user_id, 'patreon', v_patreon_user_id_hash, v_patreon_user_id_fingerprint,
                v_proof_email_hash, v_proof_email_masked, TRUE, 'linked', UTC_TIMESTAMP(), p_user_id,
                JSON_OBJECT('source', 'auth_patreon_link_confirm')
            );
            UPDATE patreon_link_proofs SET external_account_id = v_external_id WHERE id = v_proof_id;
            INSERT INTO patreon_memberships (
                id, user_id, external_account_id, campaign_id, member_id_hash, member_id_fingerprint,
                patreon_user_id_hash, patreon_user_id_fingerprint, status, linked_at, last_seen_at
            ) VALUES (
                v_membership_id, p_user_id, v_external_id, v_campaign_id, v_member_id_hash,
                v_member_id_fingerprint, v_patreon_user_id_hash, v_patreon_user_id_fingerprint,
                'active', UTC_TIMESTAMP(), UTC_TIMESTAMP()
            );

            INSERT INTO patreon_entitlements_current (
                id, user_id, external_account_id, membership_id, link_status, entitlement_status,
                plan_code, sync_source, observation_version
            ) VALUES (
                CONCAT('pec-', REPLACE(UUID(), '-', '')), p_user_id, v_external_id, v_membership_id,
                'linked', 'pending', 'free', 'link_activation', 1
            ) ON DUPLICATE KEY UPDATE
                external_account_id = v_external_id, membership_id = v_membership_id,
                link_status = 'linked', entitlement_status = 'pending', plan_code = 'free',
                tier_code = NULL, tier_name = NULL, subscription_status = NULL,
                next_renewal_at = NULL, grace_period_until = NULL,
                last_synced_at = NULL, stale_after = NULL, safe_metadata = NULL,
                sync_source = 'link_activation', classification_version = 1,
                observation_version = observation_version + 1, updated_at = UTC_TIMESTAMP();
            SELECT observation_version INTO v_version FROM patreon_entitlements_current WHERE user_id = p_user_id;

            -- Crash-safe before contacting Patreon. A new account has its own dedupe key.
            SET v_recovery_id = CONCAT('psj-', REPLACE(UUID(), '-', ''));
            INSERT INTO patreon_sync_jobs (
                id, job_type, user_id, expected_external_account_id, dedupe_key_hash,
                priority, source, max_attempts, sanitized_metadata
            ) VALUES (
                v_recovery_id, 'user_member', p_user_id, v_external_id,
                UNHEX(SHA2(CONCAT(UPPER(SHA2(CONCAT('user_member::', p_user_id, ':'), 256)), ':', v_external_id), 256)),
                1, 'link_activation', p_max_attempts, JSON_OBJECT('reason','initial_entitlement_retry')
            );
        END IF;
    END IF;
    COMMIT;

    -- Proof identity is released only for the one call that consumed it.
    IF v_result = 'consumed' THEN
        SELECT v_result AS consume_status,
               v_external_id AS external_account_id,
               v_membership_id AS membership_id,
               v_recovery_id AS recovery_job_id,
               v_version AS observation_version,
               v_proof_id AS proof_id,
               v_user_id AS user_id,
               v_campaign_id AS campaign_id,
               v_patreon_user_id_hash AS patreon_user_id_hash,
               v_patreon_user_id_fingerprint AS patreon_user_id_fingerprint,
               v_member_id_hash AS member_id_hash,
               v_member_id_fingerprint AS member_id_fingerprint,
               v_proof_email_hash AS proof_email_hash,
               v_proof_email_masked AS proof_email_masked;
    ELSE
        SELECT v_result AS consume_status;
    END IF;
END$$

-- ===================================================================================
-- sp_patreon_link_conflict_check
-- Checks active Patreon provider/user conflicts without returning another user's data.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_link_conflict_check$$
CREATE PROCEDURE sp_patreon_link_conflict_check(
    IN p_user_id VARCHAR(64),
    IN p_provider_sub_hash BINARY(32)
)
BEGIN
    DECLARE v_other_count INT DEFAULT 0;
    DECLARE v_same_user_count INT DEFAULT 0;

    SELECT COUNT(*) INTO v_other_count
    FROM user_external_accounts
    WHERE provider = 'patreon'
      AND provider_sub_hash = p_provider_sub_hash
      AND status = 'linked'
      AND user_id <> p_user_id;

    SELECT COUNT(*) INTO v_same_user_count
    FROM user_external_accounts
    WHERE provider = 'patreon'
      AND status = 'linked'
      AND user_id = p_user_id;

    SELECT CASE
               WHEN v_other_count > 0 THEN 'linked_to_other_user'
               WHEN v_same_user_count > 0 THEN 'same_user_already_linked'
               ELSE 'clear'
           END AS conflict_status;
END$$

-- ===================================================================================
-- Retire the old second half of the split proof/link workflow.
DROP PROCEDURE IF EXISTS sp_patreon_link_account$$

-- ===================================================================================
-- sp_patreon_relink_account
-- Marks the user's prior active Patreon link as unlinked before a new explicit link.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_relink_account$$
CREATE PROCEDURE sp_patreon_relink_account(
    IN p_user_id VARCHAR(64),
    IN p_unlinked_by VARCHAR(64),
    IN p_reason VARCHAR(64)
)
BEGIN
    CALL sp_patreon_unlink_account(p_user_id, p_unlinked_by, COALESCE(p_reason, 'relink_requested'), NULL);
END$$

-- ===================================================================================
-- sp_patreon_unlink_account
-- Soft-unlinks Patreon. It never revokes local sessions; entitlement is projected free.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_unlink_account$$
CREATE PROCEDURE sp_patreon_unlink_account(
    IN p_user_id VARCHAR(64),
    IN p_unlinked_by VARCHAR(64),
    IN p_reason VARCHAR(64),
    IN p_history_id VARCHAR(64)
)
BEGIN
    DECLARE v_external_account_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_membership_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_status VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_plan_code VARCHAR(64) DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_user_id FOR UPDATE) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Unknown Patreon account owner';
    END IF;
    UPDATE patreon_link_proofs
    SET status = 'revoked', updated_at = UTC_TIMESTAMP()
    WHERE user_id = p_user_id AND status = 'pending';

    SELECT id INTO v_external_account_id
    FROM user_external_accounts
    WHERE user_id = p_user_id
      AND provider = 'patreon'
      AND identity_namespace = 'patreon'
      AND status = 'linked'
    LIMIT 1
    FOR UPDATE;

    IF v_external_account_id IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon external account is not linked';
    END IF;

    SELECT id INTO v_membership_id
    FROM patreon_memberships
    WHERE user_id = p_user_id
      AND external_account_id = v_external_account_id
      AND status IN ('pending','proof_required','active','stale')
    LIMIT 1
    FOR UPDATE;

    SELECT entitlement_status, plan_code
      INTO v_previous_status, v_previous_plan_code
    FROM patreon_entitlements_current
    WHERE user_id = p_user_id
    LIMIT 1
    FOR UPDATE;

    UPDATE user_external_accounts
    SET status = 'unlinked',
        unlinked_at = NOW(),
        unlinked_by = p_unlinked_by,
        unlink_reason = COALESCE(NULLIF(TRIM(p_reason), ''), 'user_requested')
    WHERE id = v_external_account_id;

    UPDATE patreon_memberships
    SET status = 'unlinked',
        unlinked_at = NOW(),
        unlink_reason = COALESCE(NULLIF(TRIM(p_reason), ''), 'user_requested'),
        updated_at = NOW()
    WHERE external_account_id = v_external_account_id AND user_id = p_user_id
      AND status IN ('pending','proof_required','active','stale');

    INSERT INTO patreon_entitlements_current (
        id, user_id, external_account_id, membership_id, entitlement_status,
        link_status, plan_code, tier_code, tier_name, subscription_status,
        last_synced_at, stale_after, sync_source, classification_version,
        safe_metadata, created_at, updated_at
    ) VALUES (
        CONCAT('pec-', REPLACE(UUID(), '-', '')), p_user_id, v_external_account_id, v_membership_id,
        'free', 'unlinked', 'free', NULL, NULL, 'unlinked', NOW(), NULL, 'retention', 1,
        JSON_OBJECT('reason', COALESCE(NULLIF(TRIM(p_reason), ''), 'user_requested')), NOW(), NOW()
    ) ON DUPLICATE KEY UPDATE
        external_account_id = v_external_account_id,
        membership_id = v_membership_id,
        observation_version = observation_version + 1,
        entitlement_status = 'free',
        link_status = 'unlinked',
        plan_code = 'free',
        tier_code = NULL,
        tier_name = NULL,
        next_renewal_at = NULL,
        grace_period_until = NULL,
        safe_metadata = NULL,
        subscription_status = 'unlinked',
        last_synced_at = NOW(),
        stale_after = NULL,
        sync_source = 'retention',
        updated_at = NOW();

    INSERT INTO patreon_entitlement_history (
        id, user_id, external_account_id, membership_id,
        previous_status, new_status, previous_plan_code, new_plan_code,
        previous_tier_code, new_tier_code, link_status, reason, sync_source,
        observed_at, created_at, sanitized_metadata
    ) VALUES (
        COALESCE(p_history_id, CONCAT('peh-', REPLACE(UUID(), '-', ''))), p_user_id,
        v_external_account_id, v_membership_id,
        v_previous_status, 'free', v_previous_plan_code, 'free',
        NULL, NULL, 'unlinked', COALESCE(NULLIF(TRIM(p_reason), ''), 'user_requested'), 'unlink',
        NOW(), NOW(), JSON_OBJECT('operation', 'patreon_unlink')
    );

    UPDATE patreon_sync_jobs
    SET status = 'cancelled', completed_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(),
        claimed_by = NULL, lease_until = NULL, last_error_redacted = 'account_unlinked'
    WHERE user_id = p_user_id AND status IN ('pending','retry','running')
      AND job_type IN ('user_member','campaign_member','webhook_resync')
      AND (expected_external_account_id = v_external_account_id OR expected_external_account_id IS NULL);
    COMMIT;

    SELECT v_external_account_id AS external_account_id,
           v_membership_id AS membership_id,
           1 AS affected_rows,
           'unlinked' AS link_status;
END$$

-- ===================================================================================
-- Membership changes now take place inside the guarded snapshot transaction.
DROP PROCEDURE IF EXISTS sp_patreon_membership_observe$$

-- Capture link generations before provider I/O, including accounts without a projection.
DROP PROCEDURE IF EXISTS sp_patreon_link_versions$$
DROP PROCEDURE IF EXISTS sp_patreon_link_versions_v2$$
CREATE PROCEDURE sp_patreon_link_versions_v2(IN p_user_id VARCHAR(64), IN p_provider_hash BINARY(32), IN p_after_id VARCHAR(64))
BEGIN
    SELECT e.user_id, u.user_hash, e.id AS external_account_id, e.provider_sub_hash,
           COALESCE(c.observation_version, 0) AS observation_version
    FROM user_external_accounts e
    JOIN users u ON u.id = e.user_id AND u.is_active = TRUE
    LEFT JOIN patreon_entitlements_current c ON c.user_id = e.user_id
    WHERE e.identity_namespace = 'patreon' AND e.provider = 'patreon' AND e.status = 'linked'
      AND (p_user_id IS NULL OR e.user_id = p_user_id)
      AND (p_provider_hash IS NULL OR e.active_provider_sub_hash = p_provider_hash)
      AND (p_after_id IS NULL OR e.id > p_after_id)
    ORDER BY e.id LIMIT 500;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_list_active_memberships$$
DROP PROCEDURE IF EXISTS sp_patreon_list_active_memberships_v2$$
CREATE PROCEDURE sp_patreon_list_active_memberships_v2(
    IN p_campaign_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_member_id_hash BINARY(32),
    IN p_after_id VARCHAR(64)
)
BEGIN
    SELECT pm.id AS membership_id,
           pm.user_id,
           pm.external_account_id,
           pm.campaign_id,
           COALESCE(pec.observation_version, 0) AS observation_version,
           pm.member_id_hash
    FROM patreon_memberships pm
    INNER JOIN user_external_accounts ea
        ON ea.id = pm.external_account_id
       AND ea.status = 'linked' AND ea.provider = 'patreon' AND ea.user_id = pm.user_id
       AND ea.identity_namespace = 'patreon'
    LEFT JOIN patreon_entitlements_current pec ON pec.user_id = pm.user_id
    WHERE pm.status IN ('pending','proof_required','active','stale')
      AND (p_campaign_id IS NULL OR pm.campaign_id = p_campaign_id)
      AND (p_user_id IS NULL OR pm.user_id = p_user_id)
      AND (p_member_id_hash IS NULL OR pm.member_id_hash = p_member_id_hash)
      AND (p_after_id IS NULL OR pm.id > p_after_id)
    ORDER BY pm.id LIMIT 500;
END$$

-- ===================================================================================
-- sp_patreon_entitlement_snapshot_upsert
-- Appends snapshot/history evidence and upserts current normalized entitlement.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_entitlement_snapshot_upsert$$
DROP PROCEDURE IF EXISTS sp_patreon_entitlement_snapshot_upsert_v2$$
DROP PROCEDURE IF EXISTS sp_patreon_entitlement_snapshot_upsert_v3$$
CREATE PROCEDURE sp_patreon_entitlement_snapshot_upsert_v3(
    IN p_observations JSON,
    IN p_history_id VARCHAR(64),
    IN p_current_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_external_account_id VARCHAR(64),
    IN p_observed_at DATETIME,
    IN p_sync_source VARCHAR(32),
    IN p_entitlement_status VARCHAR(32),
    IN p_link_status VARCHAR(32),
    IN p_plan_code VARCHAR(64),
    IN p_tier_code VARCHAR(64),
    IN p_tier_name VARCHAR(120),
    IN p_next_renewal_at DATETIME,
    IN p_grace_period_until DATETIME,
    IN p_stale_after DATETIME,
    IN p_reason VARCHAR(128),
    IN p_safe_metadata JSON,
    IN p_expected_version BIGINT UNSIGNED,
    IN p_recovery_id VARCHAR(64),
    IN p_job_id VARCHAR(64),
    IN p_claim_version BIGINT UNSIGNED,
    IN p_worker_id VARCHAR(128),
    IN p_all_campaigns BOOLEAN,
    IN p_level_synced_at DATETIME
)
publish: BEGIN
    DECLARE v_version BIGINT UNSIGNED DEFAULT 0;
    DECLARE v_observed_membership_id VARCHAR(64);
    DECLARE v_membership_user_id VARCHAR(64);
    DECLARE v_membership_account_id VARCHAR(64);
    DECLARE v_previous_status VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_plan_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_tier_code VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_link_status VARCHAR(64) DEFAULT NULL;
    DECLARE v_previous_membership_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_snapshot_id VARCHAR(64);
    DECLARE v_index INT;
    DECLARE v_item JSON;
    DECLARE v_membership_id VARCHAR(64);
    DECLARE v_campaign_id VARCHAR(64);
    DECLARE v_member_hash BINARY(32);
    DECLARE v_member_fp CHAR(12);
    DECLARE v_patreon_user_hash BINARY(32);
    DECLARE v_patreon_user_fp CHAR(12);
    DECLARE v_membership_status VARCHAR(32);
    DECLARE v_patron_status_normalized VARCHAR(64);
    DECLARE v_payload_hash BINARY(32);
    DECLARE v_snapshot_inserted BOOLEAN DEFAULT TRUE;
    DECLARE v_keep_current BOOLEAN DEFAULT FALSE;
    DECLARE v_changed BOOLEAN DEFAULT TRUE;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_user_id AND is_active = TRUE FOR UPDATE) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Unknown Patreon account owner';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM user_external_accounts
        WHERE id = p_external_account_id AND user_id = p_user_id AND provider = 'patreon'
          AND identity_namespace = 'patreon' AND status = 'linked' FOR UPDATE
    ) THEN
        ROLLBACK;
        SELECT FALSE AS current_updated, 'closed_link' AS discarded;
        LEAVE publish;
    END IF;

    -- Compare the version captured BEFORE fetching the member. No membership
    -- may be replaced until both the owner and the observation match.
    SELECT observation_version INTO v_version
    FROM patreon_entitlements_current WHERE user_id = p_user_id FOR UPDATE;
    IF NOT (p_expected_version <=> v_version) THEN
        ROLLBACK;
        SELECT FALSE AS current_updated, 'newer_observation' AS discarded;
        LEAVE publish;
    END IF;
    SELECT entitlement_status, plan_code, tier_code, link_status, membership_id
      INTO v_previous_status, v_previous_plan_code, v_previous_tier_code,
           v_previous_link_status, v_previous_membership_id
    FROM patreon_entitlements_current
    WHERE user_id = p_user_id
    LIMIT 1
    FOR UPDATE;

    -- All observations for one account commit together. Item zero is the
    -- classifier's selected membership. Process it last for the current row.
    IF p_observations IS NULL OR JSON_TYPE(p_observations) <> 'ARRAY'
        OR JSON_LENGTH(p_observations) NOT BETWEEN 1 AND 256 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Invalid Patreon observation set';
    END IF;
    SET v_index = JSON_LENGTH(p_observations);
    WHILE v_index > 0 DO
        SET v_index = v_index - 1;
        SET v_item = JSON_EXTRACT(p_observations, CONCAT('$[', v_index, ']'));
        SET v_membership_id = JSON_VALUE(v_item, '$.membership_id');
        SET v_campaign_id = JSON_VALUE(v_item, '$.campaign_id');
        SET v_member_hash = UNHEX(JSON_VALUE(v_item, '$.member_hash'));
        SET v_member_fp = JSON_VALUE(v_item, '$.member_fp');
        SET v_patreon_user_hash = UNHEX(JSON_VALUE(v_item, '$.subject_hash'));
        SET v_patreon_user_fp = JSON_VALUE(v_item, '$.subject_fp');
        SET v_membership_status = JSON_VALUE(v_item, '$.membership_status');
        SET v_patron_status_normalized = JSON_VALUE(v_item, '$.patron_status');
        SET v_snapshot_id = JSON_VALUE(v_item, '$.snapshot_id');
        SET v_payload_hash = UNHEX(JSON_VALUE(v_item, '$.payload_hash'));
        SET v_snapshot_inserted = TRUE;
        SET v_observed_membership_id = NULL;
        SET v_membership_user_id = NULL;
        SET v_membership_account_id = NULL;
        IF v_campaign_id IS NOT NULL THEN
            -- Reuse the active membership even after relinking. A recreated member
            -- gets its own row. Never retire another account's observation.
            SELECT id, user_id, external_account_id
              INTO v_observed_membership_id, v_membership_user_id, v_membership_account_id
            FROM patreon_memberships
            WHERE campaign_id = v_campaign_id AND active_member_hash = v_member_hash
            FOR UPDATE;
            IF v_observed_membership_id IS NULL THEN
                UPDATE patreon_memberships
                SET status = 'unlinked', unlinked_at = UTC_TIMESTAMP(), unlink_reason = 'member_superseded',
                    updated_at = UTC_TIMESTAMP()
                WHERE active_user_campaign = CONCAT(p_user_id, ':', v_campaign_id)
                  AND external_account_id = p_external_account_id;
                SET v_membership_id = CONCAT('pmem-', REPLACE(UUID(), '-', ''));
                INSERT INTO patreon_memberships (
                    id, user_id, external_account_id, campaign_id, member_id_hash, member_id_fingerprint,
                    patreon_user_id_hash, patreon_user_id_fingerprint, status, linked_at, last_seen_at, metadata
                ) VALUES (
                    v_membership_id, p_user_id, p_external_account_id, v_campaign_id, v_member_hash, v_member_fp,
                    v_patreon_user_hash, v_patreon_user_fp, v_membership_status,
                    UTC_TIMESTAMP(), UTC_TIMESTAMP(), p_safe_metadata
                );
            ELSEIF v_membership_user_id <> p_user_id OR v_membership_account_id <> p_external_account_id THEN
                SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon membership belongs to another link';
            ELSE
                SET v_membership_id = v_observed_membership_id;
                UPDATE patreon_memberships
                SET status = v_membership_status, last_seen_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(),
                    metadata = COALESCE(p_safe_metadata, metadata)
                WHERE id = v_membership_id;
            END IF;
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM patreon_memberships WHERE id = v_membership_id
              AND user_id = p_user_id AND external_account_id = p_external_account_id
              AND status IN ('active','pending','proof_required','stale') FOR UPDATE
        ) THEN
            ROLLBACK;
            SELECT FALSE AS current_updated, 'closed_membership' AS discarded;
            LEAVE publish;
        END IF;

        INSERT INTO patreon_member_snapshots (
            id, membership_id, observed_at, sync_source, patron_status_normalized,
            tier_hashes_json, last_charge_status_normalized, next_charge_at,
            payload_hash, is_complete, requires_resync, created_at, sanitized_metadata
        ) VALUES (
            v_snapshot_id, v_membership_id, COALESCE(p_observed_at, NOW()), p_sync_source,
            COALESCE(v_patron_status_normalized, 'unknown'), JSON_EXTRACT(v_item, '$.tiers'),
            JSON_VALUE(v_item, '$.charge'), JSON_VALUE(v_item, '$.next_charge' RETURNING DATETIME), v_payload_hash,
            TRUE, COALESCE(JSON_VALUE(v_item, '$.resync' RETURNING UNSIGNED), 0), NOW(), p_safe_metadata
        ) ON DUPLICATE KEY UPDATE
            requires_resync = VALUES(requires_resync),
            sanitized_metadata = COALESCE(VALUES(sanitized_metadata), sanitized_metadata);

        -- An unchanged payload hits uk_patreon_snapshot_payload: history must reference the
        -- snapshot row that already exists, never the id that was not inserted.
        IF ROW_COUNT() <> 1 THEN
            SET v_snapshot_inserted = FALSE;
            SELECT id INTO v_snapshot_id
            FROM patreon_member_snapshots
            WHERE membership_id = v_membership_id
              AND payload_hash = v_payload_hash
            LIMIT 1;
        END IF;

        IF v_index > 0 AND v_snapshot_inserted THEN
            INSERT INTO patreon_member_snapshot_history (
                id, membership_id, snapshot_id, event_type, previous_status, new_status,
                sync_source, observed_at, created_at, sanitized_metadata
            ) VALUES (
                CONCAT('pmsh-', REPLACE(UUID(), '-', '')), v_membership_id, v_snapshot_id,
                'snapshot_observed', NULL, JSON_VALUE(v_item, '$.status'),
                p_sync_source, p_observed_at, UTC_TIMESTAMP(), p_safe_metadata
            );
        END IF;
    END WHILE;

    -- With several campaigns, a non-paid read of one membership must not overwrite a
    -- paid entitlement that another still-active membership of the same user grants.
    IF NOT p_all_campaigns AND v_previous_membership_id IS NOT NULL
       AND v_previous_membership_id <> v_membership_id
       AND v_previous_status IN ('active','stale')
       AND COALESCE(v_previous_plan_code, 'free') <> 'free'
       AND COALESCE(p_plan_code, 'free') = 'free'
       AND EXISTS (
           SELECT 1 FROM patreon_memberships
           WHERE id = v_previous_membership_id AND external_account_id = p_external_account_id
             AND status IN ('pending','proof_required','active','stale')
       ) THEN
        SET v_keep_current = TRUE;
    END IF;

    SET v_changed = v_previous_status IS NULL
        OR NOT (v_previous_membership_id <=> v_membership_id)
        OR NOT (v_previous_status <=> COALESCE(p_entitlement_status, 'pending'))
        OR NOT (v_previous_plan_code <=> COALESCE(p_plan_code, 'free'))
        OR NOT (v_previous_tier_code <=> p_tier_code)
        OR NOT (v_previous_link_status <=> COALESCE(p_link_status, 'linked'));

    IF NOT v_keep_current THEN
        INSERT INTO patreon_entitlements_current (
            id, user_id, external_account_id, membership_id, entitlement_status,
            link_status, plan_code, tier_code, tier_name, subscription_status,
            next_renewal_at, grace_period_until, last_synced_at, stale_after,
            sync_source, classification_version, safe_metadata, created_at, updated_at
        ) VALUES (
            COALESCE(p_current_id, CONCAT('pec-', REPLACE(UUID(), '-', ''))), p_user_id,
            p_external_account_id, v_membership_id, COALESCE(p_entitlement_status, 'pending'),
            COALESCE(p_link_status, 'linked'), COALESCE(p_plan_code, 'free'), p_tier_code,
            p_tier_name, v_patron_status_normalized, p_next_renewal_at, p_grace_period_until,
            p_level_synced_at, p_stale_after, p_sync_source, 1,
            p_safe_metadata, NOW(), NOW()
        ) ON DUPLICATE KEY UPDATE
            external_account_id = VALUES(external_account_id),
            membership_id = VALUES(membership_id),
            entitlement_status = VALUES(entitlement_status),
            link_status = VALUES(link_status),
            plan_code = VALUES(plan_code),
            tier_code = VALUES(tier_code),
            tier_name = VALUES(tier_name),
            subscription_status = VALUES(subscription_status),
            next_renewal_at = VALUES(next_renewal_at),
            grace_period_until = VALUES(grace_period_until),
            last_synced_at = VALUES(last_synced_at),
            stale_after = VALUES(stale_after),
            sync_source = VALUES(sync_source),
            safe_metadata = VALUES(safe_metadata),
            updated_at = NOW();

        -- Repeated classifications, including map misses, never duplicate a transition.
        IF v_changed THEN
            INSERT INTO patreon_entitlement_history (
                id, user_id, external_account_id, membership_id,
                previous_status, new_status, previous_plan_code, new_plan_code,
                previous_tier_code, new_tier_code, link_status, reason, sync_source,
                observed_at, created_at, sanitized_metadata
            ) VALUES (
                COALESCE(p_history_id, CONCAT('peh-', REPLACE(UUID(), '-', ''))), p_user_id,
                p_external_account_id, v_membership_id,
                v_previous_status, COALESCE(p_entitlement_status, 'pending'),
                v_previous_plan_code, COALESCE(p_plan_code, 'free'),
                v_previous_tier_code, p_tier_code, COALESCE(p_link_status, 'linked'),
                COALESCE(p_reason, 'snapshot_upsert'), p_sync_source,
                COALESCE(p_observed_at, NOW()), NOW(), p_safe_metadata
            );
        END IF;
    END IF;

    IF v_snapshot_inserted OR (v_changed AND NOT v_keep_current) THEN
        INSERT INTO patreon_member_snapshot_history (
            id, membership_id, snapshot_id, event_type, previous_status, new_status,
            sync_source, observed_at, created_at, sanitized_metadata
        ) VALUES (
            CONCAT('pmsh-', REPLACE(UUID(), '-', '')), v_membership_id, v_snapshot_id,
            'snapshot_observed', v_previous_status, COALESCE(p_entitlement_status, 'pending'),
            p_sync_source, COALESCE(p_observed_at, NOW()), NOW(), p_safe_metadata
        );
    END IF;

    UPDATE patreon_entitlements_current
    SET observation_version = v_version + 1 WHERE user_id = p_user_id;

    -- Do not finish work that has been claimed or merged with a newer request.
    IF p_recovery_id IS NOT NULL AND p_entitlement_status NOT IN ('pending','stale') THEN
        UPDATE patreon_sync_jobs
        SET status = 'completed', completed_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP()
        WHERE id = p_recovery_id AND source = 'link_activation' AND status = 'pending'
          AND attempts = 0 AND expected_external_account_id = p_external_account_id
          AND user_id = p_user_id;
    END IF;
    IF p_all_campaigns AND p_job_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM patreon_sync_jobs WHERE id=p_job_id AND job_type='full_campaign'
    ) THEN
        -- The matching observation_version proves the webhook preceded this
        -- provider read. Never finish running, retried or operator-owned work.
        UPDATE patreon_sync_jobs
        SET status='completed', completed_at=UTC_TIMESTAMP(), updated_at=UTC_TIMESTAMP()
        WHERE user_id=p_user_id AND expected_external_account_id=p_external_account_id
          AND job_type='user_member' AND source='webhook' AND status='pending' AND attempts=0
          AND not_before<=UTC_TIMESTAMP();
    END IF;
    -- Acquire the claim lock first. A wait for another transaction must not
    -- let an expired lease pass using the time at the beginning of the wait.
    IF p_job_id IS NOT NULL THEN
        DO (SELECT id FROM patreon_sync_jobs WHERE id=p_job_id FOR UPDATE);
    END IF;
    IF p_job_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM patreon_sync_jobs WHERE id = p_job_id AND status = 'running'
          AND claimed_by = p_worker_id AND claim_version = p_claim_version AND lease_until > SYSDATE()
          AND attempts <= max_attempts
          AND (job_type = 'full_campaign' OR (user_id=p_user_id AND expected_external_account_id = p_external_account_id))
        FOR UPDATE
    ) THEN
        ROLLBACK;
        SELECT FALSE AS current_updated, 'lost_claim' AS discarded;
        LEAVE publish;
    END IF;
    COMMIT;

    SELECT v_snapshot_id AS snapshot_id, v_membership_id AS membership_id,
           COALESCE(p_entitlement_status, 'pending') AS entitlement_status,
           COALESCE(p_plan_code, 'free') AS plan_code,
           NOT v_keep_current AS current_updated;
END$$

-- Current entitlement read for S2S; output is normalized and contains no raw Patreon IDs.
DROP PROCEDURE IF EXISTS sp_patreon_get_entitlement_by_user_hash$$
CREATE PROCEDURE sp_patreon_get_entitlement_by_user_hash(
    IN p_user_hash VARCHAR(255)
)
BEGIN
    SELECT u.user_hash,
           COALESCE(pec.external_source, 'patreon') AS external_source,
           COALESCE(pec.entitlement_status, 'free') AS entitlement_status,
           COALESCE(pec.link_status, 'none') AS link_status,
           COALESCE(pec.plan_code, 'free') AS plan_code,
           pec.tier_code,
           pec.tier_name,
           pec.next_renewal_at,
           pec.grace_period_until,
           pec.last_synced_at,
           pec.stale_after,
           pec.classification_version
    FROM users u
    LEFT JOIN v_patreon_effective_entitlements pec ON pec.user_id = u.id
    WHERE u.user_hash = p_user_hash
      AND u.is_active = TRUE
    LIMIT 1;
END$$

-- ===================================================================================
-- Commit a signed notification and its one recovery together. A concurrent
-- duplicate waits on the unique digest. A crash cannot commit "received".
DROP PROCEDURE IF EXISTS sp_patreon_webhook_delivery_record$$
DROP PROCEDURE IF EXISTS sp_patreon_webhook_delivery_mark$$
DROP PROCEDURE IF EXISTS sp_patreon_webhook_accept$$
CREATE PROCEDURE sp_patreon_webhook_accept(
    IN p_delivery_id VARCHAR(64), IN p_delivery_hash BINARY(32), IN p_event_type VARCHAR(80),
    IN p_member_hash BINARY(32), IN p_campaign_hash BINARY(32), IN p_body_hash BINARY(32),
    IN p_subject BINARY(32), IN p_allowed BOOLEAN, IN p_retention INT, IN p_max_attempts INT
)
accept_delivery: BEGIN
    DECLARE v_id VARCHAR(64);
    DECLARE v_status VARCHAR(32);
    DECLARE v_owner VARCHAR(64);
    DECLARE v_account VARCHAR(64);
    DECLARE v_job_type VARCHAR(32);
    DECLARE v_key BINARY(32);
    DECLARE v_reason VARCHAR(64) DEFAULT 'unsupported_event';
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    INSERT INTO patreon_webhook_deliveries (
        id, delivery_hash, event_type, member_id_hash, campaign_id_hash, raw_body_sha256,
        signature_valid, status, received_at, expires_at
    ) VALUES (
        p_delivery_id, p_delivery_hash, p_event_type, p_member_hash, p_campaign_hash, p_body_hash,
        TRUE, 'received', UTC_TIMESTAMP(), DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_retention DAY)
    ) ON DUPLICATE KEY UPDATE id=id;
    SELECT id,status INTO v_id,v_status FROM patreon_webhook_deliveries
    WHERE delivery_hash=p_delivery_hash FOR UPDATE;
    IF v_status IN ('processed','ignored','replay') THEN
        COMMIT;
        SELECT v_id AS delivery_id, 'replay' AS delivery_status;
        LEAVE accept_delivery;
    END IF;

    IF p_allowed THEN
        SET v_reason = 'member_not_linked';
        IF p_subject IS NOT NULL THEN
            SELECT user_id,id INTO v_owner,v_account FROM user_external_accounts
            WHERE identity_namespace='patreon' AND active_provider_sub_hash=p_subject AND provider='patreon';
        ELSEIF p_campaign_hash IS NOT NULL AND p_member_hash IS NOT NULL THEN
            SELECT m.user_id,m.external_account_id INTO v_owner,v_account
            FROM patreon_memberships m JOIN patreon_campaigns c ON c.id=m.campaign_id
            WHERE c.campaign_id_hash=p_campaign_hash AND m.active_member_hash=p_member_hash;
        END IF;
        IF v_owner IS NOT NULL THEN
            IF EXISTS(SELECT 1 FROM users WHERE id=v_owner AND is_active=TRUE FOR UPDATE)
               AND EXISTS(SELECT 1 FROM user_external_accounts WHERE id=v_account AND user_id=v_owner
                   AND status='linked' AND identity_namespace='patreon' AND provider='patreon' FOR UPDATE) THEN
                SET v_job_type='user_member';
                SET v_key=UNHEX(SHA2(CONCAT('user_member::',v_owner,':'),256));
                -- Invalidate in-flight reads, including an inline confirmation.
                -- Retain the last code for display without extending its validity.
                INSERT INTO patreon_entitlements_current
                    (id,user_id,external_account_id,link_status,entitlement_status,plan_code,sync_source,observation_version)
                VALUES (CONCAT('pec-', REPLACE(UUID(),'-','')),v_owner,v_account,'linked','pending','free','webhook',1)
                ON DUPLICATE KEY UPDATE
                    entitlement_status=IF(entitlement_status='active','pending',entitlement_status),
                    observation_version=observation_version+1, updated_at=UTC_TIMESTAMP();
            END IF;
        ELSEIF p_subject IS NULL THEN
            -- No unique owner. Let a single full sweep resolve the event.
            SET v_key=UNHEX(SHA2('full_campaign:all',256));
            SET v_job_type='full_campaign';
        END IF;
    END IF;
    IF v_job_type IS NOT NULL THEN
        CALL sp_patreon_sync_job_enqueue_v3(
            CONCAT('psj-',REPLACE(UUID(),'-','')), v_job_type, NULL, NULL, v_owner, v_key,
            3, NULL, 'webhook', JSON_OBJECT('reason','verified_notification'), v_account, p_max_attempts, FALSE
        );
        SET v_status='processed';
        SET v_reason=IF(v_owner IS NULL,'sweep_queued','member_queued');
        -- Keep each member's recovery until a successful full publication.
        -- Ignore inactive owners and obsolete links when grouping a burst.
        IF v_job_type='user_member' AND EXISTS (
            SELECT 1 FROM patreon_sync_jobs j
            JOIN users u ON u.id=j.user_id AND u.is_active=TRUE
            JOIN user_external_accounts e ON e.id=j.expected_external_account_id AND e.user_id=j.user_id
                AND e.identity_namespace='patreon' AND e.provider='patreon' AND e.status='linked'
            WHERE j.status='pending' AND j.not_before<=UTC_TIMESTAMP() AND j.attempts=0
              AND j.source='webhook' AND j.job_type='user_member' AND j.user_id<>v_owner
        ) THEN
            CALL sp_patreon_sync_job_enqueue_v3(
                CONCAT('psj-',REPLACE(UUID(),'-','')), 'full_campaign', NULL, NULL, NULL,
                UNHEX(SHA2('full_campaign:all',256)), 3, NULL, 'webhook',
                JSON_OBJECT('reason','webhook_batch'), NULL, p_max_attempts, FALSE
            );
            SET v_reason='webhook_batch';
        END IF;
    ELSE
        SET v_status='ignored';
    END IF;
    UPDATE patreon_webhook_deliveries SET status=v_status, processed_at=UTC_TIMESTAMP(), retry_after_at=NULL,
        sanitized_metadata=JSON_OBJECT('reason',v_reason)
    WHERE id=v_id;
    COMMIT;
    SELECT v_id AS delivery_id,v_status AS delivery_status,v_reason AS reason;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_sync_job_enqueue$$
DROP PROCEDURE IF EXISTS sp_patreon_sync_job_enqueue_v2$$
DROP PROCEDURE IF EXISTS sp_patreon_sync_job_enqueue_v3$$
CREATE PROCEDURE sp_patreon_sync_job_enqueue_v3(
    IN p_job_id VARCHAR(64),
    IN p_job_type VARCHAR(32),
    IN p_campaign_id VARCHAR(64),
    IN p_member_id_hash BINARY(32),
    IN p_user_id VARCHAR(64),
    IN p_dedupe_key_hash BINARY(32),
    IN p_priority TINYINT,
    IN p_not_before DATETIME,
    IN p_source VARCHAR(32),
    IN p_sanitized_metadata JSON,
    IN p_expected_account VARCHAR(64),
    IN p_max_attempts INT,
    IN p_report BOOLEAN
)
BEGIN
    DECLARE v_job_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_status VARCHAR(32) DEFAULT NULL;

    DECLARE v_account VARCHAR(64);
    IF p_job_type IN ('user_member','campaign_member','webhook_resync') THEN
        IF p_user_id IS NULL AND p_member_id_hash IS NOT NULL THEN
            SELECT user_id INTO p_user_id FROM patreon_memberships
            WHERE campaign_id = p_campaign_id AND active_member_hash = p_member_id_hash;
        END IF;
        SELECT id INTO v_account FROM user_external_accounts
        WHERE active_user_namespace = CONCAT(p_user_id, ':patreon') AND provider = 'patreon' FOR UPDATE;
        IF v_account IS NULL OR (p_expected_account IS NOT NULL AND p_expected_account <> v_account) THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon resync requires a current link';
        END IF;
        SET p_dedupe_key_hash = UNHEX(SHA2(CONCAT(HEX(p_dedupe_key_hash), ':', v_account), 256));
    END IF;
    -- A new notification must not be absorbed by a job that can no longer run.
    UPDATE patreon_sync_jobs SET status='failed', completed_at=UTC_TIMESTAMP(),
        claimed_by=NULL, lease_until=NULL, last_error_redacted='attempts_exhausted', updated_at=UTC_TIMESTAMP()
    WHERE active_dedupe_key_hash=p_dedupe_key_hash AND attempts >= max_attempts
      AND (status IN ('pending','retry') OR (status='running' AND COALESCE(lease_until,UTC_TIMESTAMP()) <= UTC_TIMESTAMP()));
    INSERT INTO patreon_sync_jobs (
        id, job_type, campaign_id, member_id_hash, user_id, expected_external_account_id, dedupe_key_hash,
        status, priority, not_before, attempts, max_attempts, source,
        created_at, updated_at, sanitized_metadata
    ) VALUES (
        p_job_id, p_job_type, p_campaign_id, p_member_id_hash, p_user_id, v_account, p_dedupe_key_hash,
        'pending', COALESCE(p_priority, 5), COALESCE(p_not_before, UTC_TIMESTAMP()), 0, p_max_attempts, p_source,
        NOW(), NOW(), p_sanitized_metadata
    ) ON DUPLICATE KEY UPDATE
        -- Never shorten a provider's Retry-After when merging a new request.
        priority = LEAST(priority, VALUES(priority)),
        -- An inline activation cannot finish another request that merged with it.
        source = IF(source = 'link_activation' OR (source='webhook' AND p_source='manual'), VALUES(source), source),
        -- A request that lands while the same job is running must not be lost: the
        -- running job re-queues itself once it completes (sp_patreon_sync_job_complete_v2).
        sanitized_metadata = CASE
            WHEN status = 'running' AND p_source <> 'scheduled'
                THEN JSON_SET(COALESCE(sanitized_metadata, JSON_OBJECT()), '$.rerun_requested', TRUE)
            ELSE sanitized_metadata
        END,
        updated_at = NOW();

    IF p_report THEN
    SELECT id, status INTO v_job_id, v_status
    FROM patreon_sync_jobs
    WHERE id = p_job_id;

    IF v_job_id IS NULL THEN
        -- Deduplicated into an active job: report THAT job so callers can find it.
        SELECT id, status INTO v_job_id, v_status
        FROM patreon_sync_jobs
        WHERE active_dedupe_key_hash = p_dedupe_key_hash
        LIMIT 1;
        SELECT v_job_id AS job_id, 'deduplicated' AS job_status, v_status AS existing_status;
    ELSE
        SELECT v_job_id AS job_id, 'enqueued' AS job_status, v_status AS existing_status;
    END IF;
    END IF;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_sync_job_renew$$
CREATE PROCEDURE sp_patreon_sync_job_renew(
    IN p_job_id VARCHAR(64), IN p_worker_id VARCHAR(128), IN p_claim_version BIGINT UNSIGNED, IN p_seconds INT
)
BEGIN
    DECLARE v_held BOOLEAN DEFAULT FALSE;
    DO (SELECT id FROM patreon_sync_jobs WHERE id=p_job_id FOR UPDATE);
    SELECT TRUE INTO v_held FROM patreon_sync_jobs WHERE id=p_job_id AND status='running'
      AND claimed_by=p_worker_id AND claim_version=p_claim_version AND lease_until>SYSDATE()
      AND attempts <= max_attempts AND p_seconds > 0 FOR UPDATE;
    IF v_held THEN
        UPDATE patreon_sync_jobs SET lease_until=DATE_ADD(SYSDATE(), INTERVAL p_seconds SECOND),
            updated_at=UTC_TIMESTAMP() WHERE id=p_job_id;
    END IF;
    SELECT v_held AS renewed;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_sync_job_claim$$
CREATE PROCEDURE sp_patreon_sync_job_claim(
    IN p_worker_id VARCHAR(128),
    IN p_limit INT,
    IN p_lease_seconds INT
)
BEGIN
    START TRANSACTION;

    -- Sweep all exhausted states even if a legacy retry still has a future not_before.
    UPDATE patreon_sync_jobs
    SET status = 'failed',
        completed_at = NOW(),
        claimed_by = NULL,
        lease_until = NULL,
        last_error_redacted = COALESCE(last_error_redacted, 'lease_expired_after_max_attempts'),
        updated_at = NOW()
    WHERE attempts >= max_attempts AND
        (status IN ('pending','retry') OR (status='running' AND (lease_until IS NULL OR lease_until <= UTC_TIMESTAMP())));

    DROP TEMPORARY TABLE IF EXISTS tmp_patreon_sync_claim_ids;
    CREATE TEMPORARY TABLE tmp_patreon_sync_claim_ids (id VARCHAR(64) NOT NULL PRIMARY KEY) ENGINE=MEMORY;

    INSERT INTO tmp_patreon_sync_claim_ids (id)
    SELECT id
    FROM patreon_sync_jobs
    WHERE attempts < max_attempts AND (
         (status IN ('pending','retry') AND not_before <= UTC_TIMESTAMP())
         OR (status='running' AND (lease_until IS NULL OR lease_until <= UTC_TIMESTAMP()))
    )
    ORDER BY (job_type='full_campaign') DESC, priority ASC, not_before ASC, created_at ASC, id ASC
    LIMIT p_limit
    FOR UPDATE SKIP LOCKED;

    UPDATE patreon_sync_jobs psj
    JOIN tmp_patreon_sync_claim_ids tmp ON tmp.id = psj.id
    SET psj.status = 'running',
        psj.claimed_by = p_worker_id,
        psj.claim_version = psj.claim_version + 1,
        psj.claimed_at = NOW(),
        psj.lease_until = DATE_ADD(NOW(), INTERVAL p_lease_seconds SECOND),
        psj.attempts = psj.attempts + 1,
        psj.updated_at = NOW();

    SELECT psj.*
    FROM patreon_sync_jobs psj
    JOIN tmp_patreon_sync_claim_ids tmp ON tmp.id = psj.id
    ORDER BY psj.priority ASC, psj.created_at ASC;

    DROP TEMPORARY TABLE IF EXISTS tmp_patreon_sync_claim_ids;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_sync_job_complete$$
DROP PROCEDURE IF EXISTS sp_patreon_sync_job_complete_v2$$
CREATE PROCEDURE sp_patreon_sync_job_complete_v2(
    IN p_job_id VARCHAR(64),
    IN p_status VARCHAR(32),
    IN p_retry_after_seconds INT,
    IN p_last_error_redacted TEXT,
    IN p_worker_id VARCHAR(128),
    IN p_claim_version BIGINT UNSIGNED
)
BEGIN
    DECLARE v_rerun BOOLEAN DEFAULT FALSE;
    DECLARE v_exhausted BOOLEAN DEFAULT FALSE;

    -- A completed job that received a new request while running goes back to pending
    -- in the same statement, so it never leaves the active dedupe set in between.
    SELECT p_status = 'completed'
           AND COALESCE(JSON_UNQUOTE(JSON_EXTRACT(sanitized_metadata, '$.rerun_requested')), 'false') = 'true'
           , attempts >= max_attempts
      INTO v_rerun, v_exhausted
    FROM patreon_sync_jobs
    WHERE id = p_job_id AND status='running' AND claimed_by = p_worker_id
      AND claim_version = p_claim_version AND lease_until > UTC_TIMESTAMP() FOR UPDATE;

    IF p_status IN ('pending','retry') AND v_exhausted THEN
        SET p_status = 'failed';
    END IF;
    UPDATE patreon_sync_jobs
    SET status = CASE WHEN v_rerun THEN 'pending' ELSE p_status END,
        completed_at = CASE
            WHEN v_rerun THEN NULL
            WHEN p_status IN ('completed','failed','cancelled') THEN NOW()
            ELSE completed_at
        END,
        not_before = CASE
            WHEN v_rerun THEN NOW()
            WHEN p_status = 'retry' THEN DATE_ADD(NOW(), INTERVAL COALESCE(p_retry_after_seconds, 60) SECOND)
            ELSE not_before
        END,
        attempts = CASE WHEN v_rerun THEN 0 ELSE attempts END,
        last_error_redacted = p_last_error_redacted,
        claimed_by = CASE WHEN v_rerun OR p_status IN ('pending','retry','completed','failed','cancelled') THEN NULL ELSE claimed_by END,
        lease_until = CASE WHEN v_rerun OR p_status IN ('pending','retry','completed','failed','cancelled') THEN NULL ELSE lease_until END,
        sanitized_metadata = CASE WHEN v_rerun THEN JSON_REMOVE(sanitized_metadata, '$.rerun_requested') ELSE sanitized_metadata END,
        updated_at = NOW()
    WHERE id = p_job_id AND status='running' AND claimed_by = p_worker_id
      AND claim_version = p_claim_version AND lease_until > SYSDATE();

    SELECT p_job_id AS job_id, CASE WHEN ROW_COUNT() = 0 THEN 'discarded' WHEN v_rerun THEN 'pending' ELSE p_status END AS job_status;
END$$

-- ===================================================================================
-- Campaign / tier-map catalog. The server-only tier-map config is the classification
-- authority; the runtime mirrors it here (HMAC/fingerprints only) so memberships can
-- reference their campaign and the ROOT dashboard lists the map actually in force.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_catalog_campaign_upsert$$
CREATE PROCEDURE sp_patreon_catalog_campaign_upsert(
    IN p_campaign_db_id VARCHAR(64),
    IN p_campaign_id_hash BINARY(32),
    IN p_campaign_id_fingerprint CHAR(12),
    IN p_display_name VARCHAR(120),
    IN p_enabled BOOLEAN
)
BEGIN
    INSERT INTO patreon_campaigns (
        id, campaign_id_hash, campaign_id_fingerprint, display_name,
        status, enabled, created_at, updated_at, metadata
    ) VALUES (
        p_campaign_db_id, p_campaign_id_hash, p_campaign_id_fingerprint, p_display_name,
        CASE WHEN p_enabled THEN 'enabled' ELSE 'disabled' END, p_enabled, NOW(), NOW(),
        JSON_OBJECT('source', 'runtime_tier_map_config')
    ) ON DUPLICATE KEY UPDATE
        display_name = COALESCE(VALUES(display_name), display_name),
        status = VALUES(status),
        enabled = VALUES(enabled),
        updated_at = NOW();

    SELECT p_campaign_db_id AS campaign_id;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_catalog_tier_upsert$$
CREATE PROCEDURE sp_patreon_catalog_tier_upsert(
    IN p_tier_db_id VARCHAR(64),
    IN p_campaign_db_id VARCHAR(64),
    IN p_tier_id_hash BINARY(32),
    IN p_tier_id_fingerprint CHAR(12),
    IN p_plan_code VARCHAR(64),
    IN p_tier_code VARCHAR(64),
    IN p_tier_name VARCHAR(120),
    IN p_priority INT,
    IN p_active BOOLEAN
)
BEGIN
    INSERT INTO patreon_tier_map (
        id, campaign_id, tier_id_hash, tier_id_fingerprint,
        plan_code, tier_code, tier_name, priority, active,
        effective_from, created_at, updated_at, metadata
    ) VALUES (
        p_tier_db_id, p_campaign_db_id, p_tier_id_hash, p_tier_id_fingerprint,
        p_plan_code, p_tier_code, p_tier_name, COALESCE(p_priority, 0), p_active,
        NOW(), NOW(), NOW(), JSON_OBJECT('source', 'runtime_tier_map_config')
    ) ON DUPLICATE KEY UPDATE
        plan_code = VALUES(plan_code),
        tier_code = VALUES(tier_code),
        tier_name = VALUES(tier_name),
        priority = VALUES(priority),
        active = VALUES(active),
        effective_until = NULL,
        updated_at = NOW();

    SELECT p_tier_db_id AS tier_map_id;
END$$

-- Deactivates catalog rows that are no longer configured. Nothing is deleted:
-- memberships keep referencing their campaign and history stays intact.
DROP PROCEDURE IF EXISTS sp_patreon_catalog_retire_missing$$
CREATE PROCEDURE sp_patreon_catalog_retire_missing(
    IN p_campaign_ids JSON,
    IN p_tier_map_ids JSON
)
BEGIN
    DECLARE v_tiers INT DEFAULT 0;
    DECLARE v_campaigns INT DEFAULT 0;

    UPDATE patreon_tier_map
    SET active = FALSE, updated_at = NOW()
    WHERE active = TRUE
      AND NOT JSON_CONTAINS(COALESCE(p_tier_map_ids, JSON_ARRAY()), JSON_QUOTE(id));
    SET v_tiers = ROW_COUNT();

    UPDATE patreon_campaigns
    SET enabled = FALSE, status = 'disabled', updated_at = NOW()
    WHERE enabled = TRUE
      AND NOT JSON_CONTAINS(COALESCE(p_campaign_ids, JSON_ARRAY()), JSON_QUOTE(id));
    SET v_campaigns = ROW_COUNT();

    SELECT v_tiers AS tier_map_rows_retired, v_campaigns AS campaigns_retired;
END$$

-- ===================================================================================
-- Token state and raw-payload quarantine helpers. State is global/server-only.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_provider_token_state_upsert$$
CREATE PROCEDURE sp_patreon_provider_token_state_upsert(
    IN p_token_state_id VARCHAR(64),
    IN p_access_token_ciphertext LONGBLOB,
    IN p_refresh_token_ciphertext LONGBLOB,
    IN p_token_fingerprint CHAR(12),
    IN p_encryption_key_id VARCHAR(128),
    IN p_expires_at DATETIME,
    IN p_status VARCHAR(32),
    IN p_last_error_redacted TEXT
)
BEGIN
    INSERT INTO patreon_provider_token_state (
        id, provider, token_kind, access_token_ciphertext, refresh_token_ciphertext,
        token_fingerprint, encryption_key_id, expires_at, refreshed_at, rotated_at,
        status, last_error_redacted, created_at, updated_at
    ) VALUES (
        p_token_state_id, 'patreon', 'creator', p_access_token_ciphertext, p_refresh_token_ciphertext,
        p_token_fingerprint, p_encryption_key_id, p_expires_at, NOW(), NOW(),
        COALESCE(p_status, 'disabled'), p_last_error_redacted, NOW(), NOW()
    ) ON DUPLICATE KEY UPDATE
        -- A failure write carries no token material: keep the last good encrypted
        -- tokens so the next refresh (or a restart) can still use them.
        refreshed_at = CASE WHEN VALUES(access_token_ciphertext) IS NOT NULL THEN NOW() ELSE refreshed_at END,
        rotated_at = CASE WHEN VALUES(refresh_token_ciphertext) IS NOT NULL THEN NOW() ELSE rotated_at END,
        access_token_ciphertext = COALESCE(VALUES(access_token_ciphertext), access_token_ciphertext),
        refresh_token_ciphertext = COALESCE(VALUES(refresh_token_ciphertext), refresh_token_ciphertext),
        token_fingerprint = COALESCE(VALUES(token_fingerprint), token_fingerprint),
        encryption_key_id = VALUES(encryption_key_id),
        expires_at = CASE WHEN VALUES(access_token_ciphertext) IS NOT NULL THEN VALUES(expires_at) ELSE expires_at END,
        status = VALUES(status),
        last_error_redacted = VALUES(last_error_redacted),
        updated_at = NOW();

    SELECT 'upserted' AS token_state_status;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_provider_token_state_get$$
CREATE PROCEDURE sp_patreon_provider_token_state_get()
BEGIN
    SELECT id, provider, token_kind, token_fingerprint, encryption_key_id,
           expires_at, refreshed_at, rotated_at, status, last_error_redacted,
           created_at, updated_at
    FROM patreon_provider_token_state
    WHERE provider = 'patreon'
      AND token_kind = 'creator'
    LIMIT 1;
END$$

-- Server-only read of the encrypted creator-token state so a restarted process uses the
-- last refreshed token instead of the (possibly rotated-out) bootstrap env value. Never
-- exposed through health, admin, or S2S surfaces.
DROP PROCEDURE IF EXISTS sp_patreon_provider_token_state_get_encrypted$$
CREATE PROCEDURE sp_patreon_provider_token_state_get_encrypted()
BEGIN
    SELECT access_token_ciphertext, refresh_token_ciphertext, encryption_key_id,
           expires_at, refreshed_at, status
    FROM patreon_provider_token_state
    WHERE provider = 'patreon'
      AND token_kind = 'creator'
    LIMIT 1;
END$$

DROP PROCEDURE IF EXISTS sp_patreon_raw_payload_quarantine_insert$$
CREATE PROCEDURE sp_patreon_raw_payload_quarantine_insert(
    IN p_quarantine_id VARCHAR(64),
    IN p_payload_hash BINARY(32),
    IN p_source VARCHAR(32),
    IN p_payload_ciphertext LONGBLOB,
    IN p_encryption_key_id VARCHAR(128),
    IN p_capture_reason VARCHAR(128),
    IN p_retention_days INT,
    IN p_created_by VARCHAR(64),
    IN p_sanitized_metadata JSON
)
BEGIN
    IF p_retention_days IS NULL OR p_retention_days < 1 OR p_retention_days > 30 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Patreon raw payload retention must be 1-30 days';
    END IF;

    INSERT INTO patreon_raw_payload_quarantine (
        id, payload_hash, source, payload_ciphertext, encryption_key_id,
        capture_reason, received_at, purge_at, created_by, sanitized_metadata
    ) VALUES (
        p_quarantine_id, p_payload_hash, p_source, p_payload_ciphertext, p_encryption_key_id,
        p_capture_reason, NOW(), DATE_ADD(NOW(), INTERVAL p_retention_days DAY), p_created_by,
        p_sanitized_metadata
    );

    SELECT p_quarantine_id AS quarantine_id, 'quarantined' AS quarantine_status;
END$$

-- ===================================================================================
-- sp_patreon_retention_purge
-- Purges bounded proof/webhook/quarantine artifacts only. Link/snapshot/unlink history
-- is retained indefinitely and is never destructively deleted here.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_patreon_retention_purge$$
CREATE PROCEDURE sp_patreon_retention_purge(
    IN p_proof_retention_after_expiry_hours INT,
    IN p_webhook_delivery_retention_days INT,
    IN p_sync_job_retention_days INT
)
BEGIN
    DECLARE v_proof_rows INT DEFAULT 0;
    DECLARE v_webhook_rows INT DEFAULT 0;
    DECLARE v_raw_rows INT DEFAULT 0;
    DECLARE v_sync_job_rows INT DEFAULT 0;
    -- Configured windows may only shorten the documented caps (24h / 90d), never extend them.
    DECLARE v_proof_hours INT DEFAULT LEAST(GREATEST(COALESCE(p_proof_retention_after_expiry_hours, 24), 0), 24);
    DECLARE v_webhook_days INT DEFAULT LEAST(GREATEST(COALESCE(p_webhook_delivery_retention_days, 90), 1), 90);
    DECLARE v_sync_job_days INT DEFAULT LEAST(GREATEST(COALESCE(p_sync_job_retention_days, 30), 1), 365);

    DELETE FROM patreon_link_proofs
    WHERE purge_after_at <= UTC_TIMESTAMP()
       OR (expires_at <= DATE_SUB(NOW(), INTERVAL v_proof_hours HOUR));
    SET v_proof_rows = ROW_COUNT();

    DELETE FROM patreon_webhook_deliveries
    WHERE expires_at <= NOW()
       OR received_at <= DATE_SUB(NOW(), INTERVAL v_webhook_days DAY);
    SET v_webhook_rows = ROW_COUNT();

    -- Finished sync jobs are operational noise, not history; active jobs are untouched.
    DELETE FROM patreon_sync_jobs
    WHERE status IN ('completed','failed','cancelled')
      AND COALESCE(completed_at, updated_at, created_at) <= DATE_SUB(NOW(), INTERVAL v_sync_job_days DAY);
    SET v_sync_job_rows = ROW_COUNT();

    UPDATE patreon_raw_payload_quarantine
    SET payload_ciphertext = '',
        purged_at = NOW(),
        sanitized_metadata = JSON_OBJECT('retention', 'purged')
    WHERE purged_at IS NULL
      AND purge_at <= NOW();
    SET v_raw_rows = ROW_COUNT();

    SELECT v_proof_rows AS proof_requests_purged,
           v_webhook_rows AS webhook_delivery_hashes_purged,
           v_raw_rows AS raw_payloads_purged,
           v_sync_job_rows AS sync_jobs_purged,
           'link_snapshot_unlink_history_preserved_indefinitely' AS history_retention_status;
END$$

-- ===================================================================================
-- ROOT admin read surface (dashboard management)
-- Paginated, non-secret list procedures for the ROOT-only /admin/patreon endpoints.
-- These deliberately SELECT only normalized, non-secret columns: never *_hash binary
-- columns, raw_body_sha256, dedupe_key_hash, last_error_redacted text, or *_metadata
-- blobs. Each follows the two-result-set pattern (page rows, then a total_count scalar)
-- mirroring sp_billing_group_list so the dashboard pagination contract lines up.
-- ===================================================================================

-- List current Patreon entitlements across users (keyed on the non-secret user_hash so
-- the dashboard can link a row back to its existing user pages and per-user resync).
DROP PROCEDURE IF EXISTS sp_patreon_admin_list_entitlements$$
CREATE PROCEDURE sp_patreon_admin_list_entitlements(
    IN p_status VARCHAR(32),
    IN p_plan_code VARCHAR(64),
    IN p_link_status VARCHAR(32),
    IN p_search VARCHAR(255),
    IN p_limit INT,
    IN p_offset INT
)
BEGIN
    SELECT SQL_CALC_FOUND_ROWS
           u.user_hash,
           u.username AS display_name,
           COALESCE(pec.entitlement_status, 'free') AS entitlement_status,
           COALESCE(pec.link_status, 'none') AS link_status,
           COALESCE(pec.plan_code, 'free') AS plan_code,
           pec.tier_code,
           pec.tier_name,
           pec.next_renewal_at,
           pec.last_synced_at,
           pec.stale_after,
           pec.updated_at
    FROM v_patreon_effective_entitlements pec
    JOIN v_users u ON u.id = pec.user_id
    WHERE (p_status IS NULL OR p_status = '' OR pec.entitlement_status = p_status)
      AND (p_plan_code IS NULL OR p_plan_code = '' OR pec.plan_code = p_plan_code)
      AND (p_link_status IS NULL OR p_link_status = '' OR pec.link_status = p_link_status)
      AND (
          p_search IS NULL OR p_search = ''
          OR u.user_hash = p_search
          OR u.username LIKE CONCAT(REPLACE(REPLACE(p_search, '%', '\\%'), '_', '\\_'), '%')
          OR u.email LIKE CONCAT(REPLACE(REPLACE(p_search, '%', '\\%'), '_', '\\_'), '%')
      )
    ORDER BY pec.updated_at DESC, pec.created_at DESC, pec.user_id
    LIMIT p_limit OFFSET p_offset;

    SELECT FOUND_ROWS() AS total_count;
END$$

-- One user's entitlement transitions, newest first. Normalized columns only: no hashes,
-- payload digests, provider ids or metadata blobs.
DROP PROCEDURE IF EXISTS sp_patreon_admin_entitlement_history$$
CREATE PROCEDURE sp_patreon_admin_entitlement_history(
    IN p_user_hash VARCHAR(255),
    IN p_limit INT
)
BEGIN
    SELECT peh.id AS history_id,
           peh.previous_status,
           peh.new_status,
           peh.previous_plan_code,
           peh.new_plan_code,
           peh.previous_tier_code,
           peh.new_tier_code,
           peh.link_status,
           peh.reason,
           peh.sync_source,
           peh.observed_at
    FROM patreon_entitlement_history peh
    JOIN v_users u ON u.id = peh.user_id
    WHERE u.user_hash = p_user_hash
    ORDER BY peh.observed_at DESC, peh.created_at DESC, peh.id DESC
    LIMIT p_limit;
END$$

-- List configured tier-map entries from the durable DB table (NOT server config), so
-- only fingerprints + internal plan/tier codes are exposed, never raw campaign/tier IDs.
DROP PROCEDURE IF EXISTS sp_patreon_admin_list_tier_map$$
CREATE PROCEDURE sp_patreon_admin_list_tier_map(
    IN p_active TINYINT,
    IN p_limit INT,
    IN p_offset INT
)
BEGIN
    SELECT SQL_CALC_FOUND_ROWS
           pc.campaign_id_fingerprint AS campaign_fingerprint,
           pc.display_name AS campaign_name,
           tm.tier_id_fingerprint AS tier_fingerprint,
           tm.plan_code,
           tm.tier_code,
           tm.tier_name,
           tm.priority,
           tm.active,
           tm.effective_from,
           tm.effective_until
    FROM patreon_tier_map tm
    JOIN patreon_campaigns pc ON pc.id = tm.campaign_id
    WHERE (p_active IS NULL OR tm.active = p_active)
    ORDER BY tm.priority ASC, tm.effective_from DESC, tm.id
    LIMIT p_limit OFFSET p_offset;

    SELECT FOUND_ROWS() AS total_count;
END$$

-- List sync jobs for operational monitoring. Errors are reduced to a boolean has_error
-- flag only; the raw redacted error text and dedupe/member hashes are never returned.
DROP PROCEDURE IF EXISTS sp_patreon_admin_list_sync_jobs$$
CREATE PROCEDURE sp_patreon_admin_list_sync_jobs(
    IN p_status VARCHAR(32),
    IN p_limit INT,
    IN p_offset INT
)
BEGIN
    SELECT SQL_CALC_FOUND_ROWS
           id AS job_id,
           job_type,
           status,
           priority,
           attempts,
           max_attempts,
           not_before,
           source,
           created_at,
           updated_at,
           completed_at,
           (last_error_redacted IS NOT NULL) AS has_error
    FROM patreon_sync_jobs
    WHERE (p_status IS NULL OR p_status = '' OR status = p_status)
    ORDER BY created_at DESC, id DESC
    LIMIT p_limit OFFSET p_offset;

    SELECT FOUND_ROWS() AS total_count;
END$$

-- List webhook deliveries for monitoring. Never returns delivery_hash, member/campaign
-- hashes, raw_body_sha256, or sanitized_metadata.
DROP PROCEDURE IF EXISTS sp_patreon_admin_list_webhooks$$
CREATE PROCEDURE sp_patreon_admin_list_webhooks(
    IN p_status VARCHAR(32),
    IN p_limit INT,
    IN p_offset INT
)
BEGIN
    SELECT SQL_CALC_FOUND_ROWS
           id AS delivery_id,
           event_type,
           status,
           signature_valid,
           received_at,
           processed_at
    FROM patreon_webhook_deliveries
    WHERE (p_status IS NULL OR p_status = '' OR status = p_status)
    ORDER BY received_at DESC, id DESC
    LIMIT p_limit OFFSET p_offset;

    SELECT FOUND_ROWS() AS total_count;
END$$

DELIMITER ;

-- ===================================================================================
-- PATREON STORED PROCEDURES COMPLETE
-- ===================================================================================
SELECT 'Patreon entitlement stored procedures created!' AS status,
       'Procedures for proof, link/unlink/relink, membership, current/history, webhooks, sync, token state, quarantine, retention, reconciliation, and ROOT admin reads' AS details;
