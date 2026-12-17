-- ===================================================================================
-- EMAIL ACTIVATION AND TRANSACTIONAL AUTH EMAIL STORED PROCEDURES
-- ===================================================================================
-- State transitions for authoritative user email lifecycle, hash-only link tokens,
-- durable outbox delivery, provider webhooks, and durable idempotency.
--
-- Security posture:
-- - Link token secrets are never accepted or stored by these procedures.
-- - Callers pass lookup_id plus a BINARY(32) HMAC token_hash computed in app code.
-- - The legacy plaintext password-reset storage pattern is intentionally not reused.
-- ===================================================================================

USE magic_auth;

SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;
SET character_set_client = utf8mb4;
SET character_set_connection = utf8mb4;
SET character_set_results = utf8mb4;
SET collation_connection = utf8mb4_unicode_ci;

DELIMITER $$

-- A single digest lock also covers the absence of a prior suppression.
DROP PROCEDURE IF EXISTS sp_email_lock_recipient$$
CREATE PROCEDURE sp_email_lock_recipient(IN p_hash BINARY(32), OUT p_blocked BOOLEAN)
BEGIN
    SET p_blocked = FALSE;
    IF p_hash IS NOT NULL THEN
        INSERT INTO email_recipient_controls(email_hash) VALUES (p_hash)
            ON DUPLICATE KEY UPDATE last_used_at=UTC_TIMESTAMP();
        SELECT COUNT(*) > 0 INTO p_blocked FROM email_suppressions
        WHERE email_hash=p_hash AND is_active FOR SHARE;
    END IF;
END$$

-- Caller owns the transaction. Provider events and manual suppression use
-- the same serialized projection. Only a delivery incident withdraws identity.
DROP PROCEDURE IF EXISTS sp_email_suppress_recipient$$
CREATE PROCEDURE sp_email_suppress_recipient(
    IN p_hash BINARY(32), IN p_reason VARCHAR(32), IN p_provider VARCHAR(50), IN p_event VARCHAR(255)
)
BEGIN
    DECLARE v_blocked BOOLEAN;
    DECLARE v_done BOOLEAN DEFAULT FALSE;
    DECLARE v_user VARCHAR(64);
    DECLARE v_locked VARCHAR(64);
    DECLARE v_primary BOOLEAN;
    DECLARE v_changed BOOLEAN;
    DECLARE v_next VARCHAR(64);
    DECLARE owners CURSOR FOR
        SELECT DISTINCT user_id FROM user_emails WHERE email_hash=p_hash
          AND removed_at IS NULL ORDER BY user_id FOR UPDATE;
    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_done=TRUE;

    CALL sp_email_lock_recipient(p_hash,v_blocked);
    INSERT INTO email_suppressions
       (id,email_hash,reason,source,provider,provider_event_id,is_active,created_at)
    VALUES (CONCAT('esup-',UUID()),p_hash,p_reason,IF(p_event IS NULL,'operator','provider_webhook'),
            p_provider,p_event,TRUE,UTC_TIMESTAMP())
    ON DUPLICATE KEY UPDATE id=id;

    OPEN owners;
    contacts: LOOP
        FETCH owners INTO v_user;
        IF v_done THEN LEAVE contacts; END IF;
        SELECT id INTO v_locked FROM users WHERE id=v_user FOR UPDATE;
        SELECT COALESCE(MAX(is_primary),0),COALESCE(MAX(status='activated'),0)
        INTO v_primary,v_changed FROM user_emails WHERE user_id=v_user AND email_hash=p_hash
          AND removed_at IS NULL FOR UPDATE;
        IF p_reason IN ('complaint','hard_bounce') THEN
            UPDATE user_emails SET status='suppressed',is_primary=FALSE,updated_at=UTC_TIMESTAMP()
            WHERE user_id=v_user AND email_hash=p_hash AND removed_at IS NULL
              AND status IN ('activated','pending');
            IF v_primary THEN
                SET v_next=NULL;
                BEGIN
                    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_next=NULL;
                    SELECT id INTO v_next FROM user_emails e WHERE e.user_id=v_user AND e.status='activated'
                      AND e.removed_at IS NULL AND NOT EXISTS (
                          SELECT 1 FROM email_suppressions b WHERE b.email_hash=e.email_hash AND b.is_active FOR SHARE)
                    ORDER BY e.activated_at,e.added_at,e.id LIMIT 1 FOR UPDATE;
                END;
                IF v_next IS NOT NULL THEN
                    UPDATE user_emails SET is_primary=TRUE,updated_at=UTC_TIMESTAMP() WHERE id=v_next;
                END IF;
            END IF;
            IF v_changed THEN
                UPDATE users SET auth_generation=auth_generation+1,preserved_session=NULL,
                    auth_cleanup_attempts=0,auth_cleanup_after=UTC_TIMESTAMP() WHERE id=v_user;
            END IF;
        END IF;
        UPDATE user_email_link_tokens t JOIN user_emails e ON e.id=t.user_email_id
        SET t.revoked_at=UTC_TIMESTAMP(), t.revocation_reason='recipient_suppressed'
        WHERE t.user_id=v_user AND e.email_hash=p_hash AND t.revoked_at IS NULL AND t.consumed_at IS NULL;
    END LOOP;
    CLOSE owners;
    UPDATE patreon_link_proofs SET status='revoked',updated_at=UTC_TIMESTAMP()
    WHERE delivery_hash=p_hash AND status='pending';
    UPDATE email_messages SET status='suppressed',last_error_code='EMAIL_SUPPRESSED',
        terminal_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP()
    WHERE recipient_hash=p_hash AND status IN ('pending','retry','processing');
END$$

-- Reserve and complete in the caller's transaction. Only a complete receipt
-- becomes visible; a rollback also releases the unique (scope, key_hash).
DROP PROCEDURE IF EXISTS sp_email_idempotency_begin$$
CREATE PROCEDURE sp_email_idempotency_begin(
    IN p_id VARCHAR(64), IN p_scope VARCHAR(128), IN p_key BINARY(32),
    IN p_request BINARY(32), IN p_ttl INT, OUT p_outcome VARCHAR(16)
)
BEGIN
    DECLARE v_id VARCHAR(64);
    DECLARE v_request BINARY(32);
    DECLARE v_expires DATETIME;
    DECLARE v_status VARCHAR(16);
    DECLARE v_body JSON;
    SET p_outcome = 'new';
    IF p_id IS NOT NULL OR p_key IS NOT NULL OR p_scope IS NOT NULL OR p_request IS NOT NULL THEN
        IF p_id IS NULL OR p_key IS NULL OR p_request IS NULL OR p_scope IS NULL OR COALESCE(p_ttl,0) < 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid email receipt arguments';
        END IF;
        SET v_body = JSON_OBJECT('success', TRUE, 'message', 'If the request can be processed, it has been accepted.');
        INSERT INTO email_idempotency_keys (id, scope, key_hash, request_hash, replay_body, expires_at)
        VALUES (p_id, p_scope, p_key, p_request, v_body, DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_ttl SECOND))
        ON DUPLICATE KEY UPDATE id = id;

        SELECT id, request_hash, expires_at, status
          INTO v_id, v_request, v_expires, v_status
        FROM email_idempotency_keys WHERE scope=p_scope AND key_hash=p_key FOR UPDATE;
        IF v_id IS NULL THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email receipt collision';
        ELSEIF v_expires <= UTC_TIMESTAMP() THEN
            UPDATE email_idempotency_keys
            SET id=p_id, request_hash=p_request, status='in_progress', replay_body=v_body,
                email_message_id=NULL, user_id=NULL, recipient_hash=NULL, completed_at=NULL,
                created_at=UTC_TIMESTAMP(), expires_at=DATE_ADD(UTC_TIMESTAMP(),INTERVAL p_ttl SECOND)
            WHERE id=v_id;
        ELSEIF v_id <> p_id OR v_status <> 'in_progress' THEN
            SET p_outcome = IF(v_request = p_request, 'replayed', 'conflict');
        END IF;
    END IF;
END$$

DROP PROCEDURE IF EXISTS sp_email_idempotency_complete$$
CREATE PROCEDURE sp_email_idempotency_complete(
    IN p_id VARCHAR(64), IN p_user_id VARCHAR(64), IN p_recipient BINARY(32), IN p_message VARCHAR(64)
)
BEGIN
    IF p_id IS NOT NULL THEN
        UPDATE email_idempotency_keys
        SET user_id=p_user_id, recipient_hash=p_recipient, email_message_id=p_message,
            completed_at=UTC_TIMESTAMP(), status='complete'
        WHERE id=p_id AND status='in_progress';
        IF ROW_COUNT() <> 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email receipt reservation lost';
        END IF;
    END IF;
END$$

-- Validate the verified caller again while holding the mutation lock. A
-- separate root operator is allowed only on the administrative paths.
DROP PROCEDURE IF EXISTS sp_email_lock_authority$$
CREATE PROCEDURE sp_email_lock_authority(
    IN p_actor VARCHAR(64), IN p_target VARCHAR(64), IN p_root BOOLEAN,
    IN p_generation BIGINT UNSIGNED, IN p_binding BINARY(32), OUT p_current BIGINT UNSIGNED
)
BEGIN
    DECLARE v_actor BIGINT UNSIGNED;
    SET p_current = NULL;
    SELECT auth_generation INTO v_actor FROM users
    WHERE id=p_actor AND is_active AND p_binding IS NOT NULL
      AND (auth_generation=p_generation OR preserved_session=p_binding)
      AND ((NOT p_root AND id=p_target) OR (p_root AND user_type='root'))
    FOR UPDATE;
    IF v_actor IS NOT NULL THEN
        SELECT auth_generation INTO p_current FROM users
        WHERE id=p_target AND is_active AND (NOT p_root OR user_type <> 'root') FOR UPDATE;
    END IF;
    IF p_current IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Email authority no longer current';
    END IF;
END$$

-- Read the old primary under the same user lock as the identity change.
-- There is no link, new address or credential in this encrypted notice.
DROP PROCEDURE IF EXISTS sp_email_notify_previous_primary$$
CREATE PROCEDURE sp_email_notify_previous_primary(
    IN p_user VARCHAR(64), IN p_provider VARCHAR(50), IN p_payload LONGBLOB,
    OUT p_notice VARCHAR(32)
)
BEGIN
    DECLARE v_message VARCHAR(64) DEFAULT CONCAT('em-',UUID());
    SET p_notice = 'no_eligible_contact';
    IF p_payload IS NOT NULL AND EXISTS (
        SELECT 1 FROM email_template_catalog
        WHERE template_code='security_notification' AND is_enabled FOR SHARE
    ) THEN
        INSERT INTO email_messages(
            id, user_id, purpose, template_code, recipient_email, recipient_hash, recipient_masked,
            provider, provider_idempotency_key, render_payload_ciphertext, payload_purge_at)
        SELECT v_message, p_user, 'security_notification','security_notification',
               e.email_normalized, e.email_hash, e.email_masked, p_provider, v_message, p_payload,
               DATE_ADD(UTC_TIMESTAMP(), INTERVAL 1 DAY)
        FROM user_emails e
        WHERE e.user_id=p_user AND e.status='activated' AND e.is_primary AND e.removed_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM email_suppressions s WHERE s.email_hash=e.email_hash AND s.is_active)
        LIMIT 1;
        IF ROW_COUNT()=1 THEN SET p_notice = 'queued'; END IF;
    END IF;
END$$


-- ===================================================================================
-- sp_user_email_add_and_enqueue
-- Adds/reuses a pending user_emails row, creates a hash-only activation token, and
-- enqueues an activation email in one transaction.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_user_email_add_and_enqueue$$
CREATE PROCEDURE sp_user_email_add_and_enqueue(
    IN p_user_email_id VARCHAR(64),
    IN p_user_id VARCHAR(64),
    IN p_email_normalized VARCHAR(255),
    IN p_email_hash BINARY(32),
    IN p_email_masked VARCHAR(255),
    IN p_token_id VARCHAR(64),
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_token_fingerprint CHAR(12),
    IN p_token_ttl_seconds INT,
    IN p_email_message_id VARCHAR(64),
    IN p_provider VARCHAR(50),
    IN p_provider_idempotency_key VARCHAR(128),
    IN p_render_payload_ciphertext LONGBLOB,
    IN p_created_by VARCHAR(64),
    IN p_created_ip_hash BINARY(32),
    IN p_idempotency_id VARCHAR(64),
    IN p_idempotency_scope VARCHAR(128),
    IN p_idempotency_key_hash BINARY(32),
    IN p_idempotency_request_hash BINARY(32),
    IN p_idempotency_ttl_seconds INT,
    IN p_cooldown_seconds INT,
    IN p_generation BIGINT UNSIGNED,
    IN p_binding BINARY(32)
)
proc: BEGIN
    DECLARE v_receipt VARCHAR(16);
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_email_normalized VARCHAR(255);
    DECLARE v_last_sent DATETIME;
    DECLARE v_active_count INT DEFAULT 0;
    DECLARE v_existing_email_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_existing_status VARCHAR(32) DEFAULT NULL;

    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    SET v_email_normalized = LOWER(TRIM(p_email_normalized));

    START TRANSACTION;
    SET v_recipient=p_email_hash;
    CALL sp_email_lock_recipient(v_recipient,v_blocked);
    CALL sp_email_lock_authority(p_created_by, p_user_id, FALSE, p_generation, p_binding, v_generation);

    CALL sp_email_idempotency_begin(p_idempotency_id, p_idempotency_scope, p_idempotency_key_hash,
                                    p_idempotency_request_hash, p_idempotency_ttl_seconds, v_receipt);
    IF v_receipt <> 'new' THEN
        COMMIT;
        SELECT v_receipt AS lifecycle_status;
        LEAVE proc;
    END IF;
    IF v_blocked THEN
        CALL sp_email_idempotency_complete(p_idempotency_id,p_user_id,v_recipient,NULL);
        COMMIT;
        SELECT 'suppressed' AS lifecycle_status,NULL AS email_message_id;
        LEAVE proc;
    END IF;


    SELECT id, status, last_activation_sent_at
      INTO v_existing_email_id, v_existing_status, v_last_sent
    FROM user_emails
    WHERE user_id = p_user_id
      AND BINARY email_normalized = BINARY v_email_normalized
      AND removed_at IS NULL
      AND status IN ('pending','activated','suppressed')
    ORDER BY added_at ASC
    LIMIT 1
    FOR UPDATE;

    IF v_existing_email_id IS NULL THEN
        SELECT COUNT(*) INTO v_active_count
        FROM user_emails
        WHERE user_id = p_user_id
          AND removed_at IS NULL
          AND status IN ('pending','activated') FOR UPDATE;

        IF v_active_count >= 5 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'User cannot have more than five active email rows';
        END IF;

        INSERT INTO user_emails (
            id, user_id, email_normalized, email_hash, email_masked,
            status, is_primary, added_at, created_by, updated_at
        ) VALUES (
            p_user_email_id, p_user_id, v_email_normalized, p_email_hash, p_email_masked,
            'pending', FALSE, UTC_TIMESTAMP(), p_created_by, UTC_TIMESTAMP()
        );

        SET v_existing_email_id = p_user_email_id;
        SET v_existing_status = 'pending';
    ELSE
        UPDATE user_emails
        SET email_hash = p_email_hash,
            email_masked = p_email_masked,
            updated_at = UTC_TIMESTAMP()
        WHERE id = v_existing_email_id;
    END IF;

    IF v_existing_status='pending' AND v_last_sent > DATE_SUB(UTC_TIMESTAMP(), INTERVAL p_cooldown_seconds SECOND) THEN
        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, p_email_hash, NULL);
        COMMIT;
        SELECT v_existing_email_id AS user_email_id, NULL AS token_id,
               NULL AS email_message_id, 'cooldown' AS lifecycle_status;
    ELSEIF v_existing_status = 'activated' THEN
        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, p_email_hash, NULL);
        COMMIT;
        SELECT v_existing_email_id AS user_email_id,
               NULL AS token_id,
               NULL AS email_message_id,
               'already_activated' AS lifecycle_status;
    ELSEIF v_existing_status = 'suppressed' THEN
        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, p_email_hash, NULL);
        COMMIT;
        SELECT v_existing_email_id AS user_email_id,
               NULL AS token_id,
               NULL AS email_message_id,
               'suppressed' AS lifecycle_status;
    ELSE
        UPDATE user_email_link_tokens
        SET revoked_at = UTC_TIMESTAMP(),
            revocation_reason = 'replaced_by_new_activation'
        WHERE user_email_id = v_existing_email_id
          AND purpose = 'email_activation'
          AND consumed_at IS NULL
          AND revoked_at IS NULL;

        INSERT INTO user_email_link_tokens (
            id, user_id, user_email_id, purpose, lookup_id, token_hash,
            token_fingerprint, expires_at, created_at, created_ip_hash
        ) VALUES (
            p_token_id, p_user_id, v_existing_email_id, 'email_activation', p_lookup_id, p_token_hash,
            p_token_fingerprint, DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_token_ttl_seconds SECOND), UTC_TIMESTAMP(), p_created_ip_hash
        );

        INSERT INTO email_messages (
            id, user_id, user_email_id, token_id, purpose, template_code,
            recipient_email, recipient_hash, recipient_masked, provider,
            provider_idempotency_key, status, priority, attempt_count, max_attempts,
            next_attempt_at, render_payload_ciphertext, payload_purge_at, created_at, updated_at
        ) VALUES (
            p_email_message_id, p_user_id, v_existing_email_id, p_token_id, 'email_activation', 'email_activation',
            v_email_normalized, p_email_hash, p_email_masked, p_provider,
            p_provider_idempotency_key, 'pending', 5, 0, 8,
            UTC_TIMESTAMP(), p_render_payload_ciphertext, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY), UTC_TIMESTAMP(), UTC_TIMESTAMP()
        );

        UPDATE user_emails
        SET last_activation_sent_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP()
        WHERE id = v_existing_email_id;

        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, p_email_hash, p_email_message_id);
        COMMIT;
        SELECT v_existing_email_id AS user_email_id,
               p_token_id AS token_id,
               p_email_message_id AS email_message_id,
               'activation_enqueued' AS lifecycle_status;
    END IF;
END$$

-- ===================================================================================
-- sp_user_email_resend_and_enqueue
-- Revokes previous pending activation tokens for an owned pending email row and enqueues
-- a new activation email.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_user_email_resend_and_enqueue$$
CREATE PROCEDURE sp_user_email_resend_and_enqueue(
    IN p_user_id VARCHAR(64),
    IN p_user_email_id VARCHAR(64),
    IN p_token_id VARCHAR(64),
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_token_fingerprint CHAR(12),
    IN p_token_ttl_seconds INT,
    IN p_email_message_id VARCHAR(64),
    IN p_provider VARCHAR(50),
    IN p_provider_idempotency_key VARCHAR(128),
    IN p_render_payload_ciphertext LONGBLOB,
    IN p_created_ip_hash BINARY(32),
    IN p_idempotency_id VARCHAR(64),
    IN p_idempotency_scope VARCHAR(128),
    IN p_idempotency_key_hash BINARY(32),
    IN p_idempotency_request_hash BINARY(32),
    IN p_idempotency_ttl_seconds INT,
    IN p_cooldown_seconds INT,
    IN p_actor VARCHAR(64), IN p_root BOOLEAN,
    IN p_generation BIGINT UNSIGNED,
    IN p_binding BINARY(32)
)
proc: BEGIN
    DECLARE v_receipt VARCHAR(16);
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_email_normalized VARCHAR(255);
    DECLARE v_email_hash BINARY(32);
    DECLARE v_email_masked VARCHAR(255);
    DECLARE v_status VARCHAR(32);
    DECLARE v_last_sent DATETIME DEFAULT NULL;

    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    SELECT email_hash INTO v_recipient FROM user_emails WHERE id=p_user_email_id AND user_id=p_user_id;
    CALL sp_email_lock_recipient(v_recipient,v_blocked);
    CALL sp_email_lock_authority(p_actor, p_user_id, p_root, p_generation, p_binding, v_generation);

    CALL sp_email_idempotency_begin(p_idempotency_id, p_idempotency_scope, p_idempotency_key_hash,
                                    p_idempotency_request_hash, p_idempotency_ttl_seconds, v_receipt);
    IF v_receipt <> 'new' THEN
        COMMIT;
        SELECT v_receipt AS lifecycle_status;
        LEAVE proc;
    END IF;
    IF v_blocked THEN
        CALL sp_email_idempotency_complete(p_idempotency_id,p_user_id,v_recipient,NULL);
        COMMIT;
        SELECT 'suppressed' AS lifecycle_status,NULL AS email_message_id;
        LEAVE proc;
    END IF;


    SELECT email_normalized, email_hash, email_masked, status, last_activation_sent_at
      INTO v_email_normalized, v_email_hash, v_email_masked, v_status, v_last_sent
    FROM user_emails
    WHERE id = p_user_email_id
      AND user_id = p_user_id AND email_hash=v_recipient
      AND removed_at IS NULL
    LIMIT 1
    FOR UPDATE;

    IF v_email_normalized IS NULL THEN
        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, v_email_hash, NULL);
        COMMIT;
        SELECT 'not_found' AS lifecycle_status, NULL AS email_message_id;
    ELSEIF v_status <> 'pending' THEN
        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, v_email_hash, NULL);
        COMMIT;
        SELECT p_user_email_id AS user_email_id,
               NULL AS token_id,
               NULL AS email_message_id,
               v_status AS lifecycle_status;
    ELSEIF p_cooldown_seconds IS NOT NULL
           AND p_cooldown_seconds > 0
           AND v_last_sent IS NOT NULL
           AND v_last_sent > DATE_SUB(UTC_TIMESTAMP(), INTERVAL p_cooldown_seconds SECOND) THEN
        -- Defense-in-depth cooldown behind the route-level Redis check: refuse a
        -- resend within the cooldown window without minting/enqueuing anything.
        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, v_email_hash, NULL);
        COMMIT;
        SELECT p_user_email_id AS user_email_id,
               NULL AS token_id,
               NULL AS email_message_id,
               'cooldown' AS lifecycle_status;
    ELSE
        UPDATE user_email_link_tokens
        SET revoked_at = UTC_TIMESTAMP(),
            revocation_reason = 'replaced_by_resend'
        WHERE user_email_id = p_user_email_id
          AND purpose = 'email_activation'
          AND consumed_at IS NULL
          AND revoked_at IS NULL;

        INSERT INTO user_email_link_tokens (
            id, user_id, user_email_id, purpose, lookup_id, token_hash,
            token_fingerprint, expires_at, created_at, created_ip_hash
        ) VALUES (
            p_token_id, p_user_id, p_user_email_id, 'email_activation', p_lookup_id, p_token_hash,
            p_token_fingerprint, DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_token_ttl_seconds SECOND), UTC_TIMESTAMP(), p_created_ip_hash
        );

        INSERT INTO email_messages (
            id, user_id, user_email_id, token_id, purpose, template_code,
            recipient_email, recipient_hash, recipient_masked, provider,
            provider_idempotency_key, status, priority, attempt_count, max_attempts,
            next_attempt_at, render_payload_ciphertext, payload_purge_at, created_at, updated_at
        ) VALUES (
            p_email_message_id, p_user_id, p_user_email_id, p_token_id, 'email_activation', 'email_activation',
            v_email_normalized, v_email_hash, v_email_masked, p_provider,
            p_provider_idempotency_key, 'pending', 5, 0, 8,
            UTC_TIMESTAMP(), p_render_payload_ciphertext, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY), UTC_TIMESTAMP(), UTC_TIMESTAMP()
        );

        UPDATE user_emails
        SET last_activation_sent_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP()
        WHERE id = p_user_email_id;

        CALL sp_email_idempotency_complete(p_idempotency_id, p_user_id, v_email_hash, p_email_message_id);
        COMMIT;
        SELECT p_user_email_id AS user_email_id,
               p_token_id AS token_id,
               p_email_message_id AS email_message_id,
               'activation_resent' AS lifecycle_status;
    END IF;
END$$

-- ===================================================================================
-- sp_consume_email_activation_token
-- Atomically consumes one hash-only activation token and activates the email if no
-- global active-activated conflict exists.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_consume_email_activation_token$$
CREATE PROCEDURE sp_consume_email_activation_token(
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_consumed_ip_hash BINARY(32),
    IN p_consumed_user_agent_hash BINARY(32),
    IN p_notice_provider VARCHAR(50),
    IN p_notice_payload LONGBLOB,
    IN p_idempotency_id VARCHAR(64),
    IN p_idempotency_scope VARCHAR(128),
    IN p_idempotency_key_hash BINARY(32),
    IN p_idempotency_request_hash BINARY(32),
    IN p_idempotency_ttl_seconds INT
)
proc: BEGIN
    DECLARE v_receipt VARCHAR(16);
    DECLARE v_notice VARCHAR(32);
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_token_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_user_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_user_email_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_stored_hash BINARY(32) DEFAULT NULL;
    DECLARE v_expires_at DATETIME DEFAULT NULL;
    DECLARE v_consumed_at DATETIME DEFAULT NULL;
    DECLARE v_revoked_at DATETIME DEFAULT NULL;
    DECLARE v_email_normalized VARCHAR(255) DEFAULT NULL;
    DECLARE v_conflict_count INT DEFAULT 0;
    DECLARE v_existing_primary_count INT DEFAULT 0;
    DECLARE v_identity_changed BOOLEAN DEFAULT FALSE;
    DECLARE v_result VARCHAR(64) DEFAULT 'not_found';

    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    CALL sp_email_idempotency_begin(p_idempotency_id, p_idempotency_scope, p_idempotency_key_hash,
                                    p_idempotency_request_hash, p_idempotency_ttl_seconds, v_receipt);
    IF v_receipt <> 'new' THEN
        COMMIT;
        SELECT v_receipt AS consume_status;
        LEAVE proc;
    END IF;

    SELECT t.user_id,e.email_hash INTO v_user_id,v_recipient
    FROM user_email_link_tokens t JOIN user_emails e ON e.id=t.user_email_id
    WHERE t.lookup_id=p_lookup_id AND t.purpose='email_activation' LIMIT 1;
    CALL sp_email_lock_recipient(v_recipient,v_blocked);
    SELECT auth_generation INTO v_generation FROM users
    WHERE id=v_user_id AND is_active FOR UPDATE;

    SELECT id, user_id, user_email_id, token_hash, expires_at, consumed_at, revoked_at
      INTO v_token_id, v_user_id, v_user_email_id, v_stored_hash, v_expires_at, v_consumed_at, v_revoked_at
    FROM user_email_link_tokens
    WHERE lookup_id = p_lookup_id
      AND purpose = 'email_activation' AND user_id=v_user_id AND auth_generation=v_generation
    LIMIT 1
    FOR UPDATE;

    IF v_token_id IS NULL THEN
        SET v_result = 'not_found';
    ELSEIF p_token_hash IS NULL OR v_stored_hash <> p_token_hash THEN
        SET v_result = 'invalid';
    ELSEIF v_consumed_at IS NOT NULL THEN
        SET v_result = 'already_consumed';
    ELSEIF v_revoked_at IS NOT NULL THEN
        SET v_result = 'revoked';
    ELSEIF v_expires_at <= UTC_TIMESTAMP() THEN
        UPDATE user_email_link_tokens
        SET revoked_at = UTC_TIMESTAMP(), revocation_reason = 'expired'
        WHERE id = v_token_id;
        SET v_result = 'expired';
    ELSE
        SELECT email_normalized
          INTO v_email_normalized
        FROM user_emails
        WHERE id = v_user_email_id
          AND user_id = v_user_id
          AND removed_at IS NULL
          AND status = 'pending' AND email_hash=v_recipient AND NOT v_blocked
        LIMIT 1
        FOR UPDATE;

        IF v_email_normalized IS NULL THEN
            UPDATE user_email_link_tokens
            SET consumed_at = UTC_TIMESTAMP(),
                consumed_ip_hash = p_consumed_ip_hash,
                consumed_user_agent_hash = p_consumed_user_agent_hash,
                revocation_reason = 'email_not_pending'
            WHERE id = v_token_id;
            SET v_result = 'email_not_pending';
        ELSE
            -- FOR UPDATE serializes concurrent activations of the same address.
            -- The uk_user_emails_active_activated_email VIRTUAL unique index is
            -- the authoritative guard; this lock turns a would-be duplicate-key
            -- rollback into the clean 'activation_conflict' result below.
            SELECT COUNT(*) INTO v_conflict_count
            FROM user_emails
            WHERE email_normalized = v_email_normalized
              AND status = 'activated'
              AND removed_at IS NULL
              AND id <> v_user_email_id
            FOR UPDATE;

            UPDATE user_email_link_tokens
            SET consumed_at = UTC_TIMESTAMP(),
                consumed_ip_hash = p_consumed_ip_hash,
                consumed_user_agent_hash = p_consumed_user_agent_hash,
                revocation_reason = CASE WHEN v_conflict_count > 0 THEN 'activation_conflict' ELSE revocation_reason END
            WHERE id = v_token_id;

            IF v_conflict_count > 0 THEN
                SET v_result = 'activation_conflict';
            ELSE
                SELECT COUNT(*) INTO v_existing_primary_count
                FROM user_emails
                WHERE user_id = v_user_id
                  AND status = 'activated'
                  AND removed_at IS NULL
                  AND is_primary = TRUE
                FOR UPDATE;

                CALL sp_email_notify_previous_primary(v_user_id, p_notice_provider, p_notice_payload, v_notice);
                UPDATE user_emails
                SET status = 'activated',
                    activated_at = COALESCE(activated_at, UTC_TIMESTAMP()),
                    is_primary = CASE WHEN v_existing_primary_count = 0 THEN TRUE ELSE is_primary END,
                    updated_at = UTC_TIMESTAMP()
                WHERE id = v_user_email_id;

                SET v_generation = v_generation + 1;
                UPDATE users SET auth_generation=v_generation, preserved_session=NULL,
                    auth_cleanup_after=UTC_TIMESTAMP(), auth_cleanup_attempts=0, updated_at=UTC_TIMESTAMP()
                WHERE id=v_user_id;
                SET v_identity_changed = TRUE;
                SET v_result = 'activated';
            END IF;
        END IF;
    END IF;

    CALL sp_email_idempotency_complete(p_idempotency_id, IF(v_generation IS NULL,NULL,v_user_id), NULL, NULL);
    COMMIT;
    SELECT v_result AS consume_status,
           v_user_id AS user_id,
           v_user_email_id AS user_email_id,
           v_identity_changed AS identity_changed, v_generation AS auth_generation,
           v_notice AS notice_status;
END$$

-- ===================================================================================
-- sp_user_email_remove
-- Marks an owned email removed, revokes pending activation tokens, and safely updates
-- primary/shadow state.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_user_email_remove$$
CREATE PROCEDURE sp_user_email_remove(
    IN p_user_id VARCHAR(64),
    IN p_user_email_id VARCHAR(64),
    IN p_removed_by VARCHAR(64),
    IN p_notice_provider VARCHAR(50),
    IN p_notice_payload LONGBLOB,
    IN p_generation BIGINT UNSIGNED,
    IN p_binding BINARY(32)
)
BEGIN
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_notice VARCHAR(32);
    DECLARE v_is_primary BOOLEAN DEFAULT FALSE;
    DECLARE v_status VARCHAR(32) DEFAULT NULL;
    DECLARE v_next_primary_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_next_primary_email VARCHAR(255) DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    CALL sp_email_lock_authority(p_user_id, p_user_id, FALSE, p_generation, p_binding, v_generation);

    SELECT is_primary, status
      INTO v_is_primary, v_status
    FROM user_emails
    WHERE id = p_user_email_id
      AND user_id = p_user_id
      AND removed_at IS NULL
    LIMIT 1
    FOR UPDATE;

    IF v_status IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email row does not exist for user';
    END IF;

    CALL sp_email_notify_previous_primary(p_user_id, p_notice_provider, p_notice_payload, v_notice);
    UPDATE user_emails
    SET status = 'removed',
        is_primary = FALSE,
        removed_at = UTC_TIMESTAMP(),
        updated_at = UTC_TIMESTAMP()
    WHERE id = p_user_email_id;

    UPDATE user_email_link_tokens
    SET revoked_at = UTC_TIMESTAMP(),
        revocation_reason = 'email_removed'
    WHERE user_email_id = p_user_email_id
      AND consumed_at IS NULL
      AND revoked_at IS NULL;

    IF v_is_primary = TRUE THEN
        SELECT id, email_normalized
          INTO v_next_primary_id, v_next_primary_email
        FROM user_emails
        WHERE user_id = p_user_id
          AND status = 'activated'
          AND removed_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM email_suppressions s WHERE s.email_hash=user_emails.email_hash AND s.is_active FOR SHARE)
        ORDER BY activated_at ASC, added_at ASC, id ASC
        LIMIT 1
        FOR UPDATE;

        IF v_next_primary_id IS NOT NULL THEN
            UPDATE user_emails
            SET is_primary = TRUE, updated_at = UTC_TIMESTAMP()
            WHERE id = v_next_primary_id;
        END IF;
    END IF;

    SET v_generation = v_generation + 1;
    UPDATE users SET auth_generation=v_generation, preserved_session=p_binding,
        auth_cleanup_after=UTC_TIMESTAMP(), auth_cleanup_attempts=0, updated_at=UTC_TIMESTAMP()
    WHERE id=p_user_id;

    COMMIT;
    SELECT p_user_email_id AS user_email_id, v_generation AS auth_generation,
           v_notice AS notice_status,
           v_next_primary_id AS new_primary_email_id,
           (v_is_primary AND v_next_primary_id IS NULL) AS last_contact_removed,
           'removed' AS lifecycle_status;
END$$

-- ===================================================================================
-- sp_user_email_set_primary
-- Switches primary to an owned active activated email and updates the authoritative primary email.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_user_email_set_primary$$
CREATE PROCEDURE sp_user_email_set_primary(
    IN p_user_id VARCHAR(64),
    IN p_user_email_id VARCHAR(64),
    IN p_notice_provider VARCHAR(50),
    IN p_notice_payload LONGBLOB,
    IN p_generation BIGINT UNSIGNED,
    IN p_binding BINARY(32)
)
proc: BEGIN
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_notice VARCHAR(32);
    DECLARE v_is_primary BOOLEAN;
    DECLARE v_email_normalized VARCHAR(255) DEFAULT NULL;

    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    SELECT email_hash INTO v_recipient FROM user_emails WHERE id=p_user_email_id AND user_id=p_user_id;
    CALL sp_email_lock_recipient(v_recipient,v_blocked);
    CALL sp_email_lock_authority(p_user_id, p_user_id, FALSE, p_generation, p_binding, v_generation);

    SELECT email_normalized, is_primary
      INTO v_email_normalized, v_is_primary
    FROM user_emails
    WHERE id = p_user_email_id
      AND user_id = p_user_id
      AND status = 'activated' AND NOT v_blocked AND email_hash=v_recipient
      AND removed_at IS NULL
    LIMIT 1
    FOR UPDATE;

    IF v_email_normalized IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Primary email must be an active activated email owned by the user';
    END IF;

    IF v_is_primary THEN
        COMMIT;
        SELECT p_user_email_id AS user_email_id, 'already_primary' AS lifecycle_status;
        LEAVE proc;
    END IF;
    CALL sp_email_notify_previous_primary(p_user_id, p_notice_provider, p_notice_payload, v_notice);
    UPDATE user_emails
    SET is_primary = FALSE, updated_at = UTC_TIMESTAMP()
    WHERE user_id = p_user_id
      AND removed_at IS NULL
      AND is_primary = TRUE;

    UPDATE user_emails
    SET is_primary = TRUE, updated_at = UTC_TIMESTAMP()
    WHERE id = p_user_email_id;

    SET v_generation = v_generation + 1;
    UPDATE users SET auth_generation=v_generation, preserved_session=p_binding,
        auth_cleanup_after=UTC_TIMESTAMP(), auth_cleanup_attempts=0, updated_at=UTC_TIMESTAMP()
    WHERE id=p_user_id;

    COMMIT;
    SELECT p_user_email_id AS user_email_id, v_generation AS auth_generation,
           v_notice AS notice_status,
           v_email_normalized AS email_normalized,
           'primary_changed' AS lifecycle_status;
END$$

-- ===================================================================================
-- sp_user_email_list_for_user
-- Authenticated owner list of non-removed email states.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_user_email_list_for_user$$
CREATE PROCEDURE sp_user_email_list_for_user(
    IN p_user_id VARCHAR(64)
)
BEGIN
    SELECT id,
           email_normalized,
           email_masked,
           status,
           is_primary,
           added_at,
           activated_at,
           removed_at,
           last_activation_sent_at,
           updated_at
    FROM user_emails
    WHERE user_id = p_user_id
      AND removed_at IS NULL
    ORDER BY is_primary DESC, added_at ASC;
END$$

-- ===================================================================================
-- sp_admin_user_email_list
-- Admin/root masked/hash list for a target user. Does not return plaintext full email.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_admin_user_email_list$$
CREATE PROCEDURE sp_admin_user_email_list(
    IN p_target_user_id VARCHAR(64)
)
BEGIN
    SELECT id,
           user_id,
           HEX(email_hash) AS email_hash,
           email_masked,
           status,
           is_primary,
           added_at,
           activated_at,
           removed_at,
           last_activation_sent_at,
           updated_at
    FROM user_emails
    WHERE user_id = p_target_user_id
    ORDER BY removed_at IS NULL DESC, is_primary DESC, added_at ASC;
END$$

-- ===================================================================================
-- sp_password_reset_link_enqueue
-- Self-service forgot-password: generic public posture. If an active activated email or
-- username resolves to a recipient, creates a hash-only reset token and outbox message.
-- All reset purposes share the users row lock and supersede earlier recovery links.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_password_reset_link_enqueue$$
CREATE PROCEDURE sp_password_reset_link_enqueue(
    IN p_identifier VARCHAR(255),
    IN p_token_id VARCHAR(64),
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_token_fingerprint CHAR(12),
    IN p_token_ttl_seconds INT,
    IN p_email_message_id VARCHAR(64),
    IN p_provider VARCHAR(50),
    IN p_provider_idempotency_key VARCHAR(128),
    IN p_render_payload_ciphertext LONGBLOB,
    IN p_created_ip_hash BINARY(32),
    IN p_idempotency_id VARCHAR(64),
    IN p_idempotency_scope VARCHAR(128),
    IN p_idempotency_key_hash BINARY(32),
    IN p_idempotency_request_hash BINARY(32),
    IN p_idempotency_ttl_seconds INT
)
proc: BEGIN
    DECLARE v_receipt VARCHAR(16);
    DECLARE v_identifier_normalized VARCHAR(255);
    DECLARE v_user_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_username VARCHAR(100) DEFAULT NULL;
    DECLARE v_password_hash VARCHAR(255) DEFAULT NULL;
    DECLARE v_bound_token_hash BINARY(32) DEFAULT NULL;
    DECLARE v_user_email_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_email_normalized VARCHAR(255) DEFAULT NULL;
    DECLARE v_email_hash BINARY(32) DEFAULT NULL;
    DECLARE v_email_masked VARCHAR(255) DEFAULT NULL;

    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    SET v_identifier_normalized = LOWER(TRIM(p_identifier));

    START TRANSACTION;

    CALL sp_email_idempotency_begin(p_idempotency_id, p_idempotency_scope, p_idempotency_key_hash,
                                    p_idempotency_request_hash, p_idempotency_ttl_seconds, v_receipt);
    IF v_receipt <> 'new' THEN
        COMMIT;
        SELECT v_receipt AS request_status;
        LEAVE proc;
    END IF;

    -- Discover the owner without locking tokens/emails before the user. Revalidate
    -- the recipient with a current locking read after acquiring the users row.
    SELECT ue.user_id,ue.email_hash
      INTO v_user_id,v_recipient
    FROM user_emails ue
    JOIN users u ON u.id = ue.user_id AND u.is_active = TRUE
    WHERE ue.status = 'activated'
      AND ue.removed_at IS NULL
      AND (ue.email_normalized = v_identifier_normalized OR u.username = p_identifier)
    ORDER BY ue.is_primary DESC, ue.activated_at ASC, ue.added_at ASC
    LIMIT 1;

    CALL sp_email_lock_recipient(v_recipient,v_blocked);
    IF v_user_id IS NOT NULL AND NOT v_blocked THEN
        SELECT username, password_hash
          INTO v_username, v_password_hash
        FROM users
        WHERE id = v_user_id AND is_active = TRUE
        FOR UPDATE;

        IF v_password_hash IS NOT NULL THEN
            SELECT id, email_normalized, email_hash, email_masked
              INTO v_user_email_id, v_email_normalized, v_email_hash, v_email_masked
            FROM user_emails
            WHERE user_id = v_user_id
              AND status = 'activated' AND email_hash=v_recipient
              AND removed_at IS NULL
              AND (email_normalized = v_identifier_normalized OR v_username = p_identifier)
            ORDER BY is_primary DESC, activated_at ASC, added_at ASC
            LIMIT 1
            FOR UPDATE;
        END IF;
    END IF;

    IF v_user_email_id IS NOT NULL THEN
        -- The application supplies a peppered HMAC of a random split token.
        -- Bind that verifier to a digest of the security-relevant user row state;
        -- every password-hash change invalidates it, including manual changes.
        SET v_bound_token_hash = UNHEX(SHA2(CONCAT(
            'password-reset:v2:', HEX(p_token_hash), ':',
            SHA2(CONCAT(HEX(v_user_id), ':', HEX(v_password_hash)), 256)
        ), 256));

        UPDATE user_email_link_tokens
        SET revoked_at = UTC_TIMESTAMP(), revocation_reason = 'superseded'
        WHERE user_id = v_user_id
          AND purpose IN ('password_reset','admin_password_reset')
          AND consumed_at IS NULL
          AND revoked_at IS NULL;

        INSERT INTO user_email_link_tokens (
            id, user_id, user_email_id, purpose, lookup_id, token_hash,
            token_fingerprint, expires_at, created_at, created_ip_hash
        ) VALUES (
            p_token_id, v_user_id, v_user_email_id, 'password_reset', p_lookup_id, v_bound_token_hash,
            p_token_fingerprint, DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_token_ttl_seconds SECOND), UTC_TIMESTAMP(), p_created_ip_hash
        );

        INSERT INTO email_messages (
            id, user_id, user_email_id, token_id, purpose, template_code,
            recipient_email, recipient_hash, recipient_masked, provider,
            provider_idempotency_key, status, priority, attempt_count, max_attempts,
            next_attempt_at, render_payload_ciphertext, payload_purge_at, created_at, updated_at
        ) VALUES (
            p_email_message_id, v_user_id, v_user_email_id, p_token_id, 'password_reset', 'password_reset',
            v_email_normalized, v_email_hash, v_email_masked, p_provider,
            p_provider_idempotency_key, 'pending', 5, 0, 8,
            UTC_TIMESTAMP(), p_render_payload_ciphertext, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY), UTC_TIMESTAMP(), UTC_TIMESTAMP()
        );
    ELSE
        SET v_user_id = NULL;
    END IF;

    CALL sp_email_idempotency_complete(p_idempotency_id, v_user_id, v_email_hash, IF(v_user_id IS NULL, NULL, p_email_message_id));
    COMMIT;
    SELECT 'accepted' AS request_status,
           v_user_id AS user_id,
           v_user_email_id AS user_email_id,
           CASE WHEN v_user_id IS NULL THEN NULL ELSE p_email_message_id END AS email_message_id;
END$$

-- ===================================================================================
-- sp_admin_password_reset_link_enqueue
-- Admin/root reset-link enqueue. Does not mutate password and does not return plaintext
-- password, full recipient, or reset link.
-- Uses the same user lock, password-state binding, and supersession as self-service.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_admin_password_reset_link_enqueue$$
CREATE PROCEDURE sp_admin_password_reset_link_enqueue(
    IN p_target_user_id VARCHAR(64),
    IN p_created_by VARCHAR(64),
    IN p_token_id VARCHAR(64),
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_token_fingerprint CHAR(12),
    IN p_token_ttl_seconds INT,
    IN p_email_message_id VARCHAR(64),
    IN p_provider VARCHAR(50),
    IN p_provider_idempotency_key VARCHAR(128),
    IN p_render_payload_ciphertext LONGBLOB,
    IN p_created_ip_hash BINARY(32),
    IN p_generation BIGINT UNSIGNED,
    IN p_binding BINARY(32)
)
BEGIN
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_password_hash VARCHAR(255) DEFAULT NULL;
    DECLARE v_bound_token_hash BINARY(32) DEFAULT NULL;
    DECLARE v_user_email_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_email_normalized VARCHAR(255) DEFAULT NULL;
    DECLARE v_email_hash BINARY(32) DEFAULT NULL;
    DECLARE v_email_masked VARCHAR(255) DEFAULT NULL;

    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
    SELECT email_hash INTO v_recipient FROM user_emails
    WHERE user_id=p_target_user_id AND status='activated' AND removed_at IS NULL
    ORDER BY is_primary DESC,activated_at,added_at,id LIMIT 1;
    CALL sp_email_lock_recipient(v_recipient,v_blocked);
    CALL sp_email_lock_authority(p_created_by, p_target_user_id, TRUE, p_generation, p_binding, v_generation);

    SELECT password_hash
      INTO v_password_hash
    FROM users
    WHERE id = p_target_user_id AND is_active = TRUE
    FOR UPDATE;

    IF v_password_hash IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Target user does not exist or is inactive';
    END IF;

    SELECT id, email_normalized, email_hash, email_masked
      INTO v_user_email_id, v_email_normalized, v_email_hash, v_email_masked
    FROM user_emails
    WHERE user_id = p_target_user_id
      AND status = 'activated' AND email_hash=v_recipient AND NOT v_blocked
      AND removed_at IS NULL
    ORDER BY is_primary DESC, activated_at ASC, added_at ASC
    LIMIT 1
    FOR UPDATE;

    IF v_user_email_id IS NOT NULL THEN
        SET v_bound_token_hash = UNHEX(SHA2(CONCAT(
            'password-reset:v2:', HEX(p_token_hash), ':',
            SHA2(CONCAT(HEX(p_target_user_id), ':', HEX(v_password_hash)), 256)
        ), 256));

        UPDATE user_email_link_tokens
        SET revoked_at = UTC_TIMESTAMP(), revocation_reason = 'superseded'
        WHERE user_id = p_target_user_id
          AND purpose IN ('password_reset','admin_password_reset')
          AND consumed_at IS NULL
          AND revoked_at IS NULL;

        INSERT INTO user_email_link_tokens (
            id, user_id, user_email_id, purpose, lookup_id, token_hash,
            token_fingerprint, expires_at, created_at, created_ip_hash
        ) VALUES (
            p_token_id, p_target_user_id, v_user_email_id, 'admin_password_reset', p_lookup_id, v_bound_token_hash,
            p_token_fingerprint, DATE_ADD(UTC_TIMESTAMP(), INTERVAL p_token_ttl_seconds SECOND), UTC_TIMESTAMP(), p_created_ip_hash
        );

        INSERT INTO email_messages (
            id, user_id, user_email_id, token_id, purpose, template_code,
            recipient_email, recipient_hash, recipient_masked, provider,
            provider_idempotency_key, status, priority, attempt_count, max_attempts,
            next_attempt_at, render_payload_ciphertext, payload_purge_at, created_at, updated_at
        ) VALUES (
            p_email_message_id, p_target_user_id, v_user_email_id, p_token_id, 'admin_password_reset', 'admin_password_reset',
            v_email_normalized, v_email_hash, v_email_masked, p_provider,
            p_provider_idempotency_key, 'pending', 4, 0, 8,
            UTC_TIMESTAMP(), p_render_payload_ciphertext, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY), UTC_TIMESTAMP(), UTC_TIMESTAMP()
        );
    END IF;

    COMMIT;
    SELECT 'accepted' AS request_status,
           p_target_user_id AS target_user_id,
           (SELECT expires_at FROM user_email_link_tokens WHERE id=p_token_id) AS expires_at,
           v_user_email_id AS user_email_id,
           CASE WHEN v_user_email_id IS NULL THEN NULL ELSE p_email_message_id END AS email_message_id;
END$$

-- ===================================================================================
-- sp_validate_password_reset_token
-- Check proof before spending password work; no authority is cached for consume.
-- ===================================================================================
-- Read-only admission proof. No state changes or locks are retained during Argon2.
-- Keep the v2 binding identical to the issuance and atomic consumption expressions.
DROP PROCEDURE IF EXISTS sp_validate_password_reset_token$$
CREATE PROCEDURE sp_validate_password_reset_token(
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_admin_token_hash BINARY(32)
)
BEGIN
    DECLARE v_purpose VARCHAR(32) DEFAULT NULL;
    SELECT t.purpose INTO v_purpose
    FROM user_email_link_tokens t
    JOIN users u ON u.id = t.user_id
    JOIN user_emails e ON e.id=t.user_email_id AND e.user_id=t.user_id
    WHERE t.lookup_id = p_lookup_id AND t.auth_generation=u.auth_generation
      AND e.status='activated' AND e.removed_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM email_suppressions s WHERE s.email_hash=e.email_hash AND s.is_active)
      AND t.purpose IN ('password_reset', 'admin_password_reset')
      AND t.consumed_at IS NULL
      AND t.revoked_at IS NULL
      AND t.expires_at > UTC_TIMESTAMP()
      AND u.is_active = TRUE
      AND t.token_hash = UNHEX(SHA2(CONCAT(
          'password-reset:v2:',
          HEX(IF(t.purpose = 'password_reset', p_token_hash, p_admin_token_hash)), ':',
          SHA2(CONCAT(HEX(u.id), ':', HEX(u.password_hash)), 256)
      ), 256))
    LIMIT 1;
    SELECT v_purpose IS NOT NULL AS token_valid, v_purpose AS purpose;
END$$

-- ===================================================================================
-- sp_consume_password_reset_token
-- Atomically consumes password reset/admin-reset token and updates password hash.
-- Lock the user before the token, then verify against the current password state.
-- Legacy unbound reset verifiers intentionally fail closed after this upgrade.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_consume_password_reset_token$$
CREATE PROCEDURE sp_consume_password_reset_token(
    IN p_lookup_id VARCHAR(32),
    IN p_token_hash BINARY(32),
    IN p_new_password_hash VARCHAR(255),
    IN p_consumed_ip_hash BINARY(32),
    IN p_consumed_user_agent_hash BINARY(32),
    IN p_idempotency_id VARCHAR(64),
    IN p_idempotency_scope VARCHAR(128),
    IN p_idempotency_key_hash BINARY(32),
    IN p_idempotency_request_hash BINARY(32),
    IN p_idempotency_ttl_seconds INT
)
proc: BEGIN
    DECLARE v_receipt VARCHAR(16);
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_token_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_user_id VARCHAR(64) DEFAULT NULL;
    DECLARE v_password_hash VARCHAR(255) DEFAULT NULL;
    DECLARE v_user_active BOOLEAN DEFAULT FALSE;
    DECLARE v_bound_token_hash BINARY(32) DEFAULT NULL;
    DECLARE v_stored_hash BINARY(32) DEFAULT NULL;
    DECLARE v_expires_at DATETIME DEFAULT NULL;
    DECLARE v_consumed_at DATETIME DEFAULT NULL;
    DECLARE v_revoked_at DATETIME DEFAULT NULL;
    DECLARE v_result VARCHAR(64) DEFAULT 'not_found';
    DECLARE v_password_changed BOOLEAN DEFAULT FALSE;

    DECLARE v_recipient BINARY(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    CALL sp_email_idempotency_begin(p_idempotency_id, p_idempotency_scope, p_idempotency_key_hash,
                                    p_idempotency_request_hash, p_idempotency_ttl_seconds, v_receipt);
    IF v_receipt <> 'new' THEN
        COMMIT;
        SELECT v_receipt AS consume_status;
        LEAVE proc;
    END IF;

    -- This first read only discovers the lock owner. Never trust token state from
    -- a snapshot: another issuance/consume may commit while we wait for the user.
    SELECT t.user_id,e.email_hash INTO v_user_id,v_recipient FROM user_email_link_tokens t
    JOIN user_emails e ON e.id=t.user_email_id
    WHERE t.lookup_id=p_lookup_id AND t.purpose IN ('password_reset','admin_password_reset') LIMIT 1;
    CALL sp_email_lock_recipient(v_recipient,v_blocked);

    IF v_user_id IS NOT NULL THEN
        SELECT password_hash, is_active, auth_generation
          INTO v_password_hash, v_user_active, v_generation
        FROM users
        WHERE id = v_user_id
        FOR UPDATE;

        SELECT t.id, t.token_hash, t.expires_at, t.consumed_at, t.revoked_at
          INTO v_token_id, v_stored_hash, v_expires_at, v_consumed_at, v_revoked_at
        FROM user_email_link_tokens t
        JOIN user_emails e ON e.id=t.user_email_id AND e.user_id=t.user_id
        WHERE t.lookup_id = p_lookup_id AND t.auth_generation=v_generation
          AND e.status='activated' AND e.removed_at IS NULL AND e.email_hash=v_recipient AND NOT v_blocked
          AND NOT EXISTS (SELECT 1 FROM email_suppressions s WHERE s.email_hash=e.email_hash AND s.is_active FOR SHARE)
          AND t.user_id = v_user_id
          AND t.purpose IN ('password_reset','admin_password_reset')
        LIMIT 1
        FOR UPDATE;

        SET v_bound_token_hash = UNHEX(SHA2(CONCAT(
            'password-reset:v2:', HEX(p_token_hash), ':',
            SHA2(CONCAT(HEX(v_user_id), ':', HEX(v_password_hash)), 256)
        ), 256));
    END IF;

    IF v_token_id IS NULL THEN
        SET v_result = 'not_found';
    ELSEIF NOT (v_stored_hash <=> v_bound_token_hash) THEN
        SET v_result = 'invalid';
    ELSEIF v_consumed_at IS NOT NULL THEN
        SET v_result = 'already_consumed';
    ELSEIF v_revoked_at IS NOT NULL THEN
        SET v_result = 'revoked';
    ELSEIF v_expires_at <= UTC_TIMESTAMP() THEN
        UPDATE user_email_link_tokens
        SET revoked_at = UTC_TIMESTAMP(), revocation_reason = 'expired'
        WHERE id = v_token_id;
        SET v_result = 'expired';
    ELSEIF NOT v_user_active THEN
        SET v_result = 'user_inactive';
    ELSE
        UPDATE user_email_link_tokens
        SET consumed_at = UTC_TIMESTAMP(),
            consumed_ip_hash = p_consumed_ip_hash,
            consumed_user_agent_hash = p_consumed_user_agent_hash
        WHERE id = v_token_id
          AND consumed_at IS NULL
          AND revoked_at IS NULL;

        SET v_generation = v_generation + 1;
        UPDATE users
        SET password_hash = p_new_password_hash,
            auth_generation=v_generation, preserved_session=NULL,
            auth_cleanup_after=UTC_TIMESTAMP(), auth_cleanup_attempts=0,
            updated_at = UTC_TIMESTAMP()
        WHERE id = v_user_id
          AND is_active = TRUE;

        SET v_password_changed = ROW_COUNT() > 0;
        SET v_result = CASE WHEN v_password_changed THEN 'password_changed' ELSE 'user_inactive' END;

        IF v_password_changed THEN
            UPDATE user_email_link_tokens
            SET revoked_at = UTC_TIMESTAMP(), revocation_reason = 'password_reset'
            WHERE user_id = v_user_id
              AND id <> v_token_id
              AND consumed_at IS NULL
              AND revoked_at IS NULL;
        END IF;
    END IF;

    CALL sp_email_idempotency_complete(p_idempotency_id, IF(v_generation IS NULL,NULL,v_user_id), NULL, NULL);
    COMMIT;
    SELECT v_result AS consume_status,
           v_user_id AS user_id,
           v_password_changed AS password_changed, v_generation AS auth_generation;
END$$

-- ===================================================================================
-- Turn an expired transport into an open investigation, never a new reservation.
-- A lost connection after a successful send must not lead to a second SMTP call.
DROP PROCEDURE IF EXISTS sp_recover_email_dispatches$$
CREATE PROCEDURE sp_recover_email_dispatches(IN p_provider VARCHAR(50))
BEGIN
    DECLARE v_deferred INT;
    DECLARE v_closed INT;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;
    START TRANSACTION;
    UPDATE email_messages SET delivery_phase='uncertain',last_error_code='EMAIL_DELIVERY_UNCERTAIN',
        attempt_count=LEAST(max_attempts,attempt_count+1),
        claimed_by=NULL,claimed_at=NULL,claim_id=NULL,lease_until=NULL,updated_at=UTC_TIMESTAMP()
    WHERE provider=p_provider AND status='processing' AND delivery_phase='dispatching'
      AND lease_until<=UTC_TIMESTAMP() ORDER BY lease_until LIMIT 50;
    SET v_deferred=ROW_COUNT();
    UPDATE email_messages SET status='dead',last_error_code='EMAIL_RECONCILIATION_EXPIRED',
        terminal_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP()
    WHERE provider=p_provider AND delivery_phase='uncertain' AND reconcile_until<=UTC_TIMESTAMP()
    ORDER BY reconcile_until LIMIT 50;
    SET v_closed=ROW_COUNT();
    COMMIT;
    SELECT v_deferred AS uncertain, v_closed AS expired;
END$$

DROP PROCEDURE IF EXISTS sp_claim_email_messages$$
CREATE PROCEDURE sp_claim_email_messages(
    IN p_worker_id VARCHAR(128), IN p_provider VARCHAR(50), IN p_limit INT, IN p_lease_seconds INT
)
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;
    IF COALESCE(p_limit,0) NOT BETWEEN 1 AND 50 OR COALESCE(p_lease_seconds,0) < 1
        OR COALESCE(p_worker_id,'')='' OR BINARY p_provider NOT IN ('fake','mailpit','resend') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Invalid email reservation';
    END IF;
    DROP TEMPORARY TABLE IF EXISTS tmp_email_claim_ids;
    CREATE TEMPORARY TABLE tmp_email_claim_ids (
        id VARCHAR(64) NOT NULL PRIMARY KEY,
        claim_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
    ) ENGINE=MEMORY;
    START TRANSACTION;
    INSERT INTO tmp_email_claim_ids (id,claim_id)
    SELECT id,HEX(RANDOM_BYTES(16)) FROM email_messages
    WHERE provider=p_provider AND (
        (status IN ('pending','retry') AND delivery_phase='idle' AND next_attempt_at <= UTC_TIMESTAMP())
        OR (status='processing' AND delivery_phase='reserved' AND lease_until <= UTC_TIMESTAMP())
    )
    ORDER BY priority,created_at,id LIMIT p_limit FOR UPDATE SKIP LOCKED;

    UPDATE email_messages em JOIN tmp_email_claim_ids t ON t.id=em.id
    SET em.status='processing',em.delivery_phase='reserved',em.claim_id=t.claim_id,
        em.claimed_by=p_worker_id,em.claimed_at=UTC_TIMESTAMP(),
        em.lease_until=DATE_ADD(UTC_TIMESTAMP(),INTERVAL p_lease_seconds SECOND),em.updated_at=UTC_TIMESTAMP();
    COMMIT;

    SELECT em.id,em.user_id,em.user_email_id,em.token_id,em.purpose,em.template_code,
           em.template_revision,em.template_version,em.template_digest,
           em.recipient_email,em.recipient_hash,em.recipient_masked,em.provider,
           em.provider_idempotency_key,em.delivery_ref,em.status,em.priority,em.attempt_count,em.max_attempts,
           em.next_attempt_at,em.claimed_by,em.claim_id,em.claimed_at,em.lease_until,
           em.render_payload_ciphertext,em.delivery_envelope,em.delivery_phase,
           pp.expires_at AS proof_expires_at,
           EXISTS (SELECT 1 FROM email_suppressions s WHERE s.email_hash=em.recipient_hash AND s.is_active) AS suppressed
    FROM email_messages em JOIN tmp_email_claim_ids t ON t.id=em.id AND t.claim_id=em.claim_id
    LEFT JOIN patreon_link_proofs pp ON pp.email_message_id=em.id
    WHERE em.status='processing' AND em.delivery_phase='reserved' AND em.provider=p_provider
      AND BINARY em.claimed_by=BINARY p_worker_id AND em.lease_until>UTC_TIMESTAMP()
    ORDER BY em.priority,em.created_at,em.id;
    DROP TEMPORARY TABLE IF EXISTS tmp_email_claim_ids;
END$$

-- This is the authorization point for the external call. The caller presents a
-- keyed verifier recomputed from the encrypted payload, never a plaintext token.
DROP PROCEDURE IF EXISTS sp_begin_email_dispatch$$
CREATE PROCEDURE sp_begin_email_dispatch(
    IN p_id VARCHAR(64), IN p_worker VARCHAR(128), IN p_claim CHAR(32), IN p_provider VARCHAR(50),
    IN p_recipient BINARY(32), IN p_envelope LONGBLOB, IN p_lookup VARCHAR(32), IN p_verifier BINARY(32),
    IN p_payload_digest BINARY(32)
)
proc: BEGIN
    DECLARE v_user VARCHAR(64);
    DECLARE v_email VARCHAR(64);
    DECLARE v_token VARCHAR(64);
    DECLARE v_purpose VARCHAR(50);
    DECLARE v_code VARCHAR(100);
    DECLARE v_generation BIGINT UNSIGNED;
    DECLARE v_password VARCHAR(255);
    DECLARE v_channel VARCHAR(255);
    DECLARE v_enabled BOOLEAN DEFAULT FALSE;
    DECLARE v_blocked BOOLEAN;
    DECLARE v_valid BOOLEAN DEFAULT TRUE;
    DECLARE v_expiry DATETIME;
    DECLARE v_purge DATETIME;
    DECLARE v_first DATETIME;
    DECLARE v_next INT;
    DECLARE v_limit INT;
    DECLARE v_status VARCHAR(32);
    DECLARE v_old_envelope LONGBLOB;
    DECLARE v_provider_key VARCHAR(128);
    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;

    START TRANSACTION;
    -- Discover keys first. Revalidate the complete binding in a current read.
    SELECT user_id,user_email_id,token_id,purpose,template_code,provider_idempotency_key
    INTO v_user,v_email,v_token,v_purpose,v_code,v_provider_key
    FROM email_messages WHERE id=p_id AND claim_id=p_claim AND provider=p_provider;
    IF v_code IS NULL THEN
        ROLLBACK;
        SELECT 'lost_lease' AS status;
        LEAVE proc;
    END IF;
    CALL sp_email_lock_recipient(p_recipient,v_blocked);
    IF v_user IS NOT NULL THEN
        SELECT auth_generation,password_hash INTO v_generation,v_password
        FROM users WHERE id=v_user AND is_active FOR UPDATE;
        SET v_valid = v_generation IS NOT NULL;
    END IF;
    IF v_purpose IN ('email_activation','password_reset','admin_password_reset') THEN
        SELECT email_normalized INTO v_channel FROM user_emails
        WHERE id=v_email AND user_id=v_user AND removed_at IS NULL AND email_hash=p_recipient
          AND status=IF(v_purpose='email_activation','pending','activated') FOR UPDATE;
        SELECT expires_at INTO v_expiry FROM user_email_link_tokens
        WHERE id=v_token AND user_id=v_user AND user_email_id=v_email
          AND purpose=v_purpose AND BINARY lookup_id=BINARY p_lookup AND auth_generation=v_generation
          AND revoked_at IS NULL AND consumed_at IS NULL
          AND token_hash=IF(v_purpose='email_activation', p_verifier, UNHEX(SHA2(CONCAT(
              'password-reset:v2:', HEX(p_verifier), ':',
              SHA2(CONCAT(HEX(v_user), ':', HEX(v_password)), 256)
          ), 256))) FOR UPDATE;
        SET v_valid = v_valid AND v_channel IS NOT NULL AND v_expiry IS NOT NULL;
    ELSEIF v_purpose='patreon_link_proof' THEN
        SELECT expires_at INTO v_expiry FROM patreon_link_proofs
        WHERE email_message_id=p_id AND user_id=v_user AND status='pending' AND attempts<max_attempts
          AND BINARY lookup_id=BINARY p_lookup AND token_hash=p_verifier FOR UPDATE;
        SET v_valid = v_valid AND v_expiry IS NOT NULL AND v_token IS NULL;
    ELSE
        SET v_valid = v_valid AND v_purpose IN ('security_notification','delivery_operation')
                      AND v_token IS NULL;
    END IF;
    SELECT is_enabled INTO v_enabled FROM email_template_catalog
    WHERE template_code=v_code AND purpose=v_purpose FOR SHARE;
    SELECT attempt_count+1,max_attempts,payload_purge_at,first_dispatch_at,delivery_envelope
      INTO v_next,v_limit,v_purge,v_first,v_old_envelope
    FROM email_messages
    WHERE id=p_id AND status='processing' AND delivery_phase='reserved'
      AND BINARY provider=BINARY p_provider AND BINARY claimed_by=BINARY p_worker
      AND BINARY claim_id=BINARY p_claim AND lease_until>UTC_TIMESTAMP()
      AND user_id <=> v_user AND user_email_id <=> v_email AND token_id <=> v_token
      AND template_code=v_code AND purpose=v_purpose AND recipient_hash=p_recipient
      AND (v_channel IS NULL OR BINARY recipient_email=BINARY v_channel)
      AND UNHEX(SHA2(render_payload_ciphertext,256))=p_payload_digest
    FOR UPDATE;
    IF v_next IS NULL THEN
        ROLLBACK;
        SELECT 'lost_lease' AS status;
        LEAVE proc;
    END IF;
    IF v_blocked OR NOT v_valid OR NOT v_enabled OR v_purge<=UTC_TIMESTAMP()
       OR v_expiry<=UTC_TIMESTAMP() OR v_next>v_limit OR p_envelope IS NULL
       OR (v_old_envelope IS NOT NULL AND NOT (v_old_envelope <=> p_envelope))
       OR (v_first IS NOT NULL AND v_first<=UTC_TIMESTAMP()-INTERVAL 23 HOUR) THEN
        SET v_status=IF(v_blocked,'suppressed','cancelled');
        UPDATE email_messages SET status=v_status,terminal_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP(),
            last_error_code=IF(v_blocked,'EMAIL_SUPPRESSED','EMAIL_NO_LONGER_ELIGIBLE')
        WHERE id=p_id;
        COMMIT;
        SELECT v_status AS status;
        LEAVE proc;
    END IF;

    INSERT INTO email_delivery_attempts
        (id,email_message_id,attempt_no,provider,worker_id,claim_id,status,created_at)
    VALUES (CONCAT('eda-',UUID()),p_id,v_next,p_provider,p_worker,p_claim,'dispatching',UTC_TIMESTAMP());
    UPDATE email_messages
    SET delivery_envelope=p_envelope,delivery_phase='dispatching',
        first_dispatch_at=COALESCE(first_dispatch_at,UTC_TIMESTAMP()),
        reconcile_until=LEAST(v_purge,COALESCE(v_expiry,v_purge),first_dispatch_at+INTERVAL 23 HOUR),
        updated_at=UTC_TIMESTAMP()
    WHERE id=p_id AND lease_until>UTC_TIMESTAMP();
    IF ROW_COUNT() <> 1 THEN
        ROLLBACK;
        SELECT 'lost_lease' AS status;
        LEAVE proc;
    END IF;
    COMMIT;
    SELECT 'dispatching' AS status,v_next AS attempt_no;
END$$

-- One local outcome per reservation. Receipts survive lease expiry, even if
-- the client lost the response to a committed close. No network I/O here.
DROP PROCEDURE IF EXISTS sp_finalize_email_message$$
CREATE PROCEDURE sp_finalize_email_message(
    IN p_id VARCHAR(64), IN p_worker VARCHAR(128), IN p_claim CHAR(32), IN p_provider VARCHAR(50),
    IN p_status VARCHAR(32), IN p_provider_message_id VARCHAR(255), IN p_error VARCHAR(100),
    IN p_delay INT, IN p_metadata JSON
)
proc: BEGIN
    DECLARE v_count INT;
    DECLARE v_max INT;
    DECLARE v_phase VARCHAR(32);
    DECLARE v_owned BOOLEAN DEFAULT FALSE;
    DECLARE v_attempt VARCHAR(64);
    DECLARE v_previous VARCHAR(32);
    DECLARE v_previous_id VARCHAR(255);
    DECLARE v_previous_error VARCHAR(100);
    DECLARE v_outcome VARCHAR(32);
    DECLARE v_kind VARCHAR(32);
    DECLARE v_reconcile DATETIME;
    DECLARE v_no INT;
    DECLARE v_expiry DATETIME;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;
    IF COALESCE(p_status,'') NOT IN ('sent','suppressed','cancelled','retry','dead','uncertain')
       OR (p_status='sent' AND COALESCE(TRIM(p_provider_message_id),'')='')
       OR p_claim IS NULL OR p_worker IS NULL OR p_provider IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Invalid email outcome';
    END IF;

    START TRANSACTION;
    SELECT attempt_count,max_attempts,delivery_phase,reconcile_until,lease_until,
           status='processing' AND BINARY claimed_by=BINARY p_worker
             AND BINARY claim_id=BINARY p_claim AND BINARY provider=BINARY p_provider
             AND delivery_phase IN ('reserved','dispatching')
      INTO v_count,v_max,v_phase,v_reconcile,v_expiry,v_owned
    FROM email_messages WHERE id=p_id FOR UPDATE;

    SELECT id,requested_outcome,outcome,provider_message_id,error_code,attempt_no
      INTO v_attempt,v_previous,v_outcome,v_previous_id,v_previous_error,v_no
    FROM email_delivery_attempts WHERE claim_id=p_claim AND email_message_id=p_id
      AND BINARY worker_id=BINARY p_worker AND BINARY provider=BINARY p_provider FOR UPDATE;

    IF v_previous IS NOT NULL AND v_previous=p_status
       AND (BINARY v_previous_id <=> BINARY p_provider_message_id)
       AND (v_previous_error <=> p_error) THEN
        COMMIT;
        SELECT v_outcome AS status,v_no AS attempt_count,TRUE AS replayed;
        LEAVE proc;
    END IF;
    IF NOT COALESCE(v_owned,FALSE) OR v_expiry IS NULL OR v_expiry<=UTC_TIMESTAMP()
        OR v_previous IS NOT NULL OR (p_status IN ('sent','uncertain') AND v_phase <> 'dispatching')
        OR (v_phase='dispatching' AND v_attempt IS NULL) THEN
        IF p_status='sent' AND v_attempt IS NOT NULL AND v_previous_id IS NULL THEN
            UPDATE email_delivery_attempts SET late_provider_message_id=p_provider_message_id
            WHERE id=v_attempt AND late_provider_message_id IS NULL;
        END IF;
        COMMIT;
        SELECT 'lost_lease' AS status;
        LEAVE proc;
    END IF;

    SET v_no=v_count+1;
    SET v_outcome=IF(p_status='retry' AND (v_no>=v_max
                        OR v_reconcile<=DATE_ADD(UTC_TIMESTAMP(),INTERVAL COALESCE(p_delay,0) SECOND)),
                        'dead',p_status);
    SET v_kind=CASE v_outcome WHEN 'retry' THEN 'temporary_failure'
                              WHEN 'dead' THEN 'permanent_failure' ELSE v_outcome END;
    IF v_attempt IS NULL THEN
        INSERT INTO email_delivery_attempts
          (id,email_message_id,attempt_no,provider,worker_id,claim_id,status,requested_outcome,
           outcome,provider_message_id,error_code,response_metadata,closed_at)
        VALUES (CONCAT('eda-',UUID()),p_id,v_no,p_provider,p_worker,p_claim,v_kind,p_status,
                v_outcome,p_provider_message_id,p_error,p_metadata,UTC_TIMESTAMP());
    ELSE
        UPDATE email_delivery_attempts
        SET status=v_kind,requested_outcome=p_status,outcome=v_outcome,provider_message_id=p_provider_message_id,
            error_code=p_error,response_metadata=p_metadata,closed_at=IF(v_outcome='uncertain',NULL,UTC_TIMESTAMP())
        WHERE id=v_attempt AND status='dispatching' AND attempt_no=v_no;
        IF ROW_COUNT() <> 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Email attempt no longer open';
        END IF;
    END IF;

    UPDATE email_messages
    SET status=IF(v_outcome='uncertain','processing',v_outcome),
        delivery_phase=IF(v_outcome='uncertain','uncertain','idle'),
        provider_message_id=IF(v_outcome='sent',p_provider_message_id,provider_message_id),
        attempt_count=v_no,sent_at=IF(v_outcome='sent',UTC_TIMESTAMP(),sent_at),
        terminal_at=IF(v_outcome IN ('retry','uncertain'),NULL,UTC_TIMESTAMP()),
        next_attempt_at=IF(v_outcome='retry',DATE_ADD(UTC_TIMESTAMP(),INTERVAL GREATEST(COALESCE(p_delay,1),1) SECOND),next_attempt_at),
        claimed_by=NULL,claimed_at=NULL,claim_id=NULL,lease_until=NULL,
        last_error_code=p_error,last_error_message=NULL,updated_at=UTC_TIMESTAMP()
    WHERE id=p_id AND lease_until>UTC_TIMESTAMP();
    IF ROW_COUNT() <> 1 THEN
        ROLLBACK;
        SELECT 'lost_lease' AS status;
        LEAVE proc;
    END IF;
    COMMIT;
    SELECT v_outcome AS status,v_no AS attempt_count,FALSE AS replayed;
END$$

-- Receipt first, projection second. A verified duplicate never replaces
-- the content of an earlier signed delivery, even on a digest conflict.
DROP PROCEDURE IF EXISTS sp_receive_email_provider_event$$
CREATE PROCEDURE sp_receive_email_provider_event(
    IN p_provider VARCHAR(50), IN p_event VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin,
    IN p_digest BINARY(32), IN p_type VARCHAR(64), IN p_occurred DATETIME(6),
    IN p_external VARCHAR(255), IN p_claimed VARCHAR(64), IN p_ref CHAR(32),
    IN p_recipient BINARY(32), IN p_status VARCHAR(16), IN p_reason VARCHAR(64)
)
BEGIN
    DECLARE v_state VARCHAR(16);
    DECLARE v_count INT;
    DECLARE v_conflict BOOLEAN;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;
    IF p_provider <> 'resend' OR p_status NOT IN ('pending','ignored','review')
       OR (p_status='pending' AND p_external IS NULL) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Invalid email receipt';
    END IF;
    START TRANSACTION;
    INSERT INTO email_provider_events (
        provider,provider_event_id,event_digest,event_type,occurred_at,provider_message_id,
        claimed_message_id,delivery_ref,recipient_hash,status,reason,processed_at
    ) VALUES (
        p_provider,p_event,p_digest,p_type,p_occurred,p_external,p_claimed,p_ref,p_recipient,
        p_status,p_reason,IF(p_status='pending',NULL,UTC_TIMESTAMP())
    ) ON DUPLICATE KEY UPDATE duplicate_count=duplicate_count+1,
        has_conflict=has_conflict OR event_digest<>p_digest;
    SELECT status,duplicate_count,has_conflict INTO v_state,v_count,v_conflict
    FROM email_provider_events WHERE provider=p_provider AND provider_event_id=p_event FOR UPDATE;
    COMMIT;
    SELECT v_state AS receipt_status,v_count AS duplicate_count,v_conflict AS has_conflict;
END$$

-- Apply one receipt with its delivery, identity and suppression effects under
-- a single transaction. External ID is unique per provider. A signed dispatch
-- reference may additionally resolve an in-doubt request with a matching hash.
DROP PROCEDURE IF EXISTS sp_apply_email_provider_event$$
CREATE PROCEDURE sp_apply_email_provider_event(
    IN p_provider VARCHAR(50), IN p_event VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin
)
proc: BEGIN
    DECLARE v_type VARCHAR(64);
    DECLARE v_external VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin;
    DECLARE v_known_external VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin;
    DECLARE v_claimed VARCHAR(64);
    DECLARE v_mid VARCHAR(64);
    DECLARE v_count INT DEFAULT 0;
    DECLARE v_ref CHAR(32) CHARACTER SET ascii COLLATE ascii_bin;
    DECLARE v_bound_ref CHAR(32) CHARACTER SET ascii COLLATE ascii_bin;
    DECLARE v_signed_hash BINARY(32);
    DECLARE v_hash BINARY(32);
    DECLARE v_created DATETIME;
    DECLARE v_time DATETIME(6);
    DECLARE v_last_time DATETIME(6);
    DECLARE v_last_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin;
    DECLARE v_last_rank INT;
    DECLARE v_rank INT;
    DECLARE v_state VARCHAR(32);
    DECLARE v_phase VARCHAR(32);
    DECLARE v_effect VARCHAR(32);
    DECLARE v_result VARCHAR(16) DEFAULT 'pending';
    DECLARE v_reason VARCHAR(64);
    DECLARE v_mark VARCHAR(32);
    DECLARE v_blocked BOOLEAN;
    DECLARE v_user VARCHAR(64);
    DECLARE v_verified_late BOOLEAN DEFAULT FALSE;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;

    START TRANSACTION;
    SELECT event_type,provider_message_id,claimed_message_id,delivery_ref,recipient_hash,received_at,occurred_at
      INTO v_type,v_external,v_claimed,v_ref,v_signed_hash,v_created,v_time
    FROM email_provider_events
    WHERE provider=p_provider AND provider_event_id=p_event AND status='pending' FOR UPDATE;
    IF v_type IS NULL THEN
        COMMIT;
        SELECT 'unchanged' AS event_status;
        LEAVE proc;
    END IF;

    SELECT COUNT(*),MIN(candidate.id) INTO v_count,v_mid FROM (
        SELECT id FROM email_messages WHERE provider=p_provider AND provider_message_id=v_external
        UNION DISTINCT
        SELECT email_message_id FROM email_delivery_attempts
        WHERE provider=p_provider AND late_provider_message_id=v_external
    ) candidate;
    SET v_verified_late=(v_count=1);
    IF v_count=0 AND v_ref IS NOT NULL AND v_signed_hash IS NOT NULL THEN
        SELECT id INTO v_mid FROM email_messages
        WHERE provider=p_provider AND delivery_ref=v_ref AND first_dispatch_at IS NOT NULL
          AND (delivery_phase='uncertain' OR status IN ('cancelled','suppressed','dead'));
    END IF;
    IF v_count>1 THEN
        SET v_result='review',v_reason='ambiguous_delivery',v_mid=NULL;
    ELSEIF v_mid IS NOT NULL THEN
        SELECT recipient_hash INTO v_hash FROM email_messages WHERE id=v_mid;
        CALL sp_email_lock_recipient(v_hash,v_blocked);
        SELECT provider_message_id,delivery_ref,status,delivery_phase,event_rank,last_event_at,last_event_id,user_id
          INTO v_known_external,v_bound_ref,v_state,v_phase,v_last_rank,v_last_time,v_last_id,v_user
        FROM email_messages WHERE id=v_mid AND provider=p_provider AND recipient_hash=v_hash FOR UPDATE;
        IF v_state IS NULL OR (v_known_external IS NOT NULL AND v_known_external<>v_external)
           OR (v_claimed IS NOT NULL AND BINARY v_claimed<>BINARY v_mid)
           OR (v_ref IS NOT NULL AND NOT (v_ref <=> v_bound_ref))
           OR (v_signed_hash IS NOT NULL AND v_signed_hash<>v_hash)
           OR (v_known_external IS NULL AND NOT v_verified_late
               AND (v_ref IS NULL OR v_signed_hash IS NULL)) THEN
            SET v_result='review',v_reason='binding_mismatch',v_mid=NULL;
        ELSEIF v_phase='dispatching' THEN
            SET v_reason='awaiting_close';
        ELSE
            SET v_effect=CASE v_type WHEN 'complained' THEN 'complained' WHEN 'bounced' THEN 'bounced'
                            WHEN 'suppressed' THEN 'suppressed' WHEN 'delivered' THEN 'delivered'
                            WHEN 'sent' THEN 'sent' END;
            SET v_rank=FIELD(v_effect,'sent','delivered','suppressed','bounced','complained');
            SET v_mark=CASE v_type WHEN 'complained' THEN 'complaint' WHEN 'bounced' THEN 'hard_bounce'
                                WHEN 'suppressed' THEN 'provider' END;
            IF v_rank=0 OR v_effect IS NULL THEN
                SET v_result='ignored',v_reason='unsupported_type';
            ELSEIF v_last_rank>v_rank OR (v_last_rank=v_rank AND
                (v_last_time>v_time OR (v_last_time=v_time AND v_last_id>=p_event))) THEN
                SET v_result='applied',v_reason='lower_precedence';
            ELSE
                IF v_phase='uncertain' THEN
                    UPDATE email_delivery_attempts SET provider_message_id=v_external,status='sent',
                        closed_at=UTC_TIMESTAMP(),outcome='sent'
                    WHERE email_message_id=v_mid AND status='uncertain' AND closed_at IS NULL;
                END IF;
                UPDATE email_messages SET
                    status=IF(v_state IN ('cancelled','dead'),v_state,v_effect),
                    provider_message_id=v_external,event_rank=v_rank,last_event_at=v_time,last_event_id=p_event,
                    sent_at=COALESCE(sent_at,v_time),terminal_at=COALESCE(terminal_at,UTC_TIMESTAMP()),
                    last_error_code=IF(v_phase='uncertain',NULL,last_error_code),updated_at=UTC_TIMESTAMP()
                WHERE id=v_mid;
                IF v_rank>v_last_rank THEN
                    IF v_mark IS NOT NULL THEN
                        CALL sp_email_suppress_recipient(v_hash,v_mark,p_provider,p_event);
                    END IF;
                    INSERT INTO activity_logs (id,user_id,activity_type,details,target_user_id,metadata,severity_level,created_at)
                    VALUES (CONCAT('act-log-',UUID()),NULL,
                        IF(v_effect='suppressed','email_suppression_updated',CONCAT('email_message_',v_effect)),
                        'Verified email provider event',v_user,JSON_OBJECT('email_message_id',v_mid,'event_type',v_type),
                        'info',UTC_TIMESTAMP());
                    IF v_mark IN ('complaint','hard_bounce') THEN
                        INSERT INTO activity_logs (id,user_id,activity_type,details,target_user_id,metadata,severity_level,created_at)
                        VALUES (CONCAT('act-log-',UUID()),NULL,'email_suppression_updated',
                            'Email channel suppressed',v_user,JSON_OBJECT('email_message_id',v_mid,'reason',v_mark),
                            'info',UTC_TIMESTAMP());
                    END IF;
                END IF;
                SET v_result='applied';
            END IF;
        END IF;
    END IF;
    IF v_result='pending' AND v_created<=UTC_TIMESTAMP()-INTERVAL 48 HOUR THEN
        SET v_result='review',v_reason='correlation_timeout';
    END IF;
    UPDATE email_provider_events
    SET status=v_result,reason=v_reason,email_message_id=v_mid,
        processing_attempts=processing_attempts+1,
        next_attempt_at=UTC_TIMESTAMP()+INTERVAL 60 SECOND,
        processed_at=IF(v_result='pending',NULL,UTC_TIMESTAMP())
    WHERE provider=p_provider AND provider_event_id=p_event;
    COMMIT;
    SELECT v_result AS event_status,v_reason AS reason;
END$$

-- sp_email_retention_purge
-- GDPR-baseline minimization for token rows, transient render payloads, recipient PII,
-- and old delivery-attempt metadata. Token rows are purged/anonymized after 30 days;
-- attempt metadata is PII-stripped after the 365-day operations window.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_email_retention_purge$$
CREATE PROCEDURE sp_email_retention_purge()
BEGIN
    DECLARE v_payload_rows INT DEFAULT 0;
    DECLARE v_recipient_rows INT DEFAULT 0;
    DECLARE v_token_rows INT DEFAULT 0;
    DECLARE v_attempt_rows INT DEFAULT 0;
    DECLARE v_event_rows INT DEFAULT 0;
    DECLARE v_idempotency_rows INT DEFAULT 0;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    UPDATE email_messages
    SET render_payload_ciphertext = NULL, delivery_envelope = NULL,
        updated_at = UTC_TIMESTAMP()
    WHERE (render_payload_ciphertext IS NOT NULL OR delivery_envelope IS NOT NULL)
      AND (
          payload_purge_at <= UTC_TIMESTAMP()
          OR terminal_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)
          OR created_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)
      );
    SET v_payload_rows = ROW_COUNT();

    UPDATE email_messages
    SET recipient_email = NULL,
        last_error_message = NULL,
        updated_at = UTC_TIMESTAMP()
    WHERE recipient_email IS NOT NULL
      AND (
          terminal_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)
          OR created_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)
      );
    SET v_recipient_rows = ROW_COUNT();

    DELETE FROM user_email_link_tokens
    WHERE (consumed_at IS NOT NULL AND consumed_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY))
       OR (revoked_at IS NOT NULL AND revoked_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY))
       OR expires_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY);
    SET v_token_rows = ROW_COUNT();

    UPDATE email_delivery_attempts
    SET error_message = NULL,
        response_metadata = JSON_OBJECT('retention', 'pii_stripped', 'retained_days', 365)
    WHERE created_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 365 DAY)
      AND (error_message IS NOT NULL OR response_metadata IS NOT NULL);
    SET v_attempt_rows = ROW_COUNT();

    UPDATE email_idempotency_keys
    SET status = 'expired',
        replay_body = JSON_OBJECT('success', TRUE, 'message', 'If the request can be processed, it has been accepted.'),
        completed_at = COALESCE(completed_at, UTC_TIMESTAMP())
    WHERE expires_at <= UTC_TIMESTAMP()
      AND status <> 'expired';
    SET v_idempotency_rows = ROW_COUNT();

    -- An uncertain or still-running delivery needs the original reference.
    DELETE FROM email_internal_receipts
    WHERE expires_at <= UTC_TIMESTAMP()
      AND EXISTS (
          SELECT 1 FROM email_messages m WHERE m.id=email_internal_receipts.email_message_id
            AND m.status NOT IN ('pending','processing','retry')
            AND (m.delivery_phase <> 'uncertain' OR m.reconcile_until <= UTC_TIMESTAMP())
      )
    ORDER BY expires_at LIMIT 5000;
    SET v_idempotency_rows = v_idempotency_rows + ROW_COUNT();

    DELETE FROM email_provider_events
    WHERE received_at<=UTC_TIMESTAMP()-INTERVAL 30 DAY ORDER BY received_at LIMIT 5000;
    SET v_event_rows=ROW_COUNT();

    DELETE FROM email_recipient_controls
    WHERE last_used_at<=UTC_TIMESTAMP()-INTERVAL 30 DAY LIMIT 5000;

    COMMIT;
    SELECT v_event_rows AS provider_event_rows_purged, v_payload_rows AS payload_rows_purged,
           v_recipient_rows AS recipient_rows_minimized,
           v_token_rows AS token_rows_purged,
           v_attempt_rows AS delivery_attempt_rows_stripped,
           v_idempotency_rows AS idempotency_rows_expired;
END$$

-- ===================================================================================
-- sp_anonymize_user_email_data
-- Tombstones user email PII for erasure while preserving minimum non-PII security and
-- delivery evidence. Pending/retry messages are cancelled so erased recipients are not
-- delivered later.
-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_anonymize_user_email_data$$
CREATE PROCEDURE sp_anonymize_user_email_data(
    IN p_user_id VARCHAR(64)
)
BEGIN
    DECLARE v_user_email_rows INT DEFAULT 0;
    DECLARE v_message_rows INT DEFAULT 0;
    DECLARE v_attempt_rows INT DEFAULT 0;
    DECLARE v_token_rows INT DEFAULT 0;
    DECLARE v_idempotency_rows INT DEFAULT 0;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    DROP TEMPORARY TABLE IF EXISTS tmp_erased_email_message_ids;
    CREATE TEMPORARY TABLE tmp_erased_email_message_ids (
        id VARCHAR(64) NOT NULL PRIMARY KEY
    ) ENGINE=MEMORY;

    INSERT INTO tmp_erased_email_message_ids (id)
    SELECT DISTINCT em.id
    FROM email_messages em
    LEFT JOIN user_emails ue ON ue.id = em.user_email_id
    WHERE em.user_id = p_user_id
       OR ue.user_id = p_user_id;

    UPDATE users
    SET updated_at = UTC_TIMESTAMP(), auth_generation=auth_generation+1,preserved_session=NULL,
        auth_cleanup_after=UTC_TIMESTAMP(),auth_cleanup_attempts=0
    WHERE id = p_user_id;

    UPDATE user_emails
    SET email_normalized = CONCAT('erased+', id, '@redacted.local'),
        email_hash = UNHEX(SHA2(CONCAT('erased:user_email:', id), 256)),
        email_masked = '[erased]',
        status = 'removed',
        is_primary = FALSE,
        removed_at = COALESCE(removed_at, UTC_TIMESTAMP()),
        updated_at = UTC_TIMESTAMP()
    WHERE user_id = p_user_id;
    SET v_user_email_rows = ROW_COUNT();

    DELETE FROM user_email_link_tokens
    WHERE user_id = p_user_id;
    SET v_token_rows = ROW_COUNT();

    UPDATE email_messages em
    JOIN tmp_erased_email_message_ids tmp ON tmp.id = em.id
    SET em.user_id = NULL,
        em.user_email_id = NULL,
        em.token_id = NULL,
        em.recipient_email = NULL,
        em.recipient_hash = UNHEX(SHA2(CONCAT('erased:email_message:', em.id), 256)),
        em.recipient_masked = '[erased]',
        em.render_payload_ciphertext = NULL, em.delivery_envelope = NULL,
        em.last_error_message = NULL,
        em.terminal_at = CASE
            WHEN em.status IN ('pending','processing','retry') THEN COALESCE(em.terminal_at, UTC_TIMESTAMP())
            ELSE em.terminal_at
        END,
        em.status = CASE
            WHEN em.status IN ('pending','processing','retry') THEN 'cancelled'
            ELSE em.status
        END,
        em.updated_at = UTC_TIMESTAMP();
    SET v_message_rows = ROW_COUNT();

    UPDATE email_delivery_attempts eda
    JOIN tmp_erased_email_message_ids tmp ON tmp.id = eda.email_message_id
    SET eda.error_message = NULL,
        eda.response_metadata = JSON_OBJECT('retention', 'user_erasure_tombstone');
    SET v_attempt_rows = ROW_COUNT();

    UPDATE email_idempotency_keys
    SET user_id = NULL,
        recipient_hash = NULL,
        replay_body = JSON_OBJECT('success', TRUE, 'message', 'If the request can be processed, it has been accepted.'),
        status = CASE WHEN status = 'in_progress' THEN 'expired' ELSE status END,
        completed_at = COALESCE(completed_at, UTC_TIMESTAMP())
    WHERE user_id = p_user_id;
    SET v_idempotency_rows = ROW_COUNT();

    DROP TEMPORARY TABLE IF EXISTS tmp_erased_email_message_ids;

    COMMIT;
    SELECT v_user_email_rows AS user_email_rows_tombstoned,
           v_message_rows AS email_message_rows_tombstoned,
           v_attempt_rows AS delivery_attempt_rows_stripped,
           v_token_rows AS token_rows_purged,
           v_idempotency_rows AS idempotency_rows_minimized;
END$$

-- ===================================================================================
DROP PROCEDURE IF EXISTS sp_email_idempotency_get$$
CREATE PROCEDURE sp_email_idempotency_get(
    IN p_scope VARCHAR(128),
    IN p_key_hash BINARY(32),
    IN p_request_hash BINARY(32)
)
BEGIN
    SELECT id,
           scope,
           IF(request_hash = p_request_hash, status, 'conflict') AS status,
           replay_status_code,
           replay_body,
           email_message_id,
           expires_at,
           created_at,
           completed_at
    FROM email_idempotency_keys
    WHERE scope = p_scope
      AND key_hash = p_key_hash
      AND expires_at > UTC_TIMESTAMP()
    LIMIT 1;
END$$

-- ===================================================================================
-- Return catalog metadata plus the active version for one code.
DROP PROCEDURE IF EXISTS sp_email_template_get_active$$
CREATE PROCEDURE sp_email_template_get_active(
    IN p_template_code VARCHAR(100)
)
BEGIN
    SELECT c.template_code,
           c.purpose,
           c.allowed_variables,
           c.required_variables,
           c.is_builtin,
           c.is_enabled,
           c.revision,
           c.builtin_digest,
           EXISTS (SELECT 1 FROM email_templates h WHERE h.template_code=c.template_code) AS has_versions,
           c.created_at AS catalog_created_at,
           c.updated_at,
           c.disabled_at,
           c.disabled_by,
           et.version,
           et.subject_template,
           et.html_template,
           et.text_template,
           et.is_active,
           et.created_at
    FROM email_template_catalog c
    LEFT JOIN email_templates et
      ON et.template_code = c.template_code
     AND et.is_active = TRUE
     AND et.version = (
         SELECT MAX(active_et.version)
         FROM email_templates active_et
         WHERE active_et.template_code = c.template_code
           AND active_et.is_active = TRUE
     )
    WHERE c.template_code = p_template_code
    LIMIT 1;
END$$

-- List catalog state plus each code's active version metadata.
DROP PROCEDURE IF EXISTS sp_email_template_list$$
CREATE PROCEDURE sp_email_template_list()
BEGIN
    SELECT c.template_code,
           c.purpose,
           c.allowed_variables,
           c.required_variables,
           c.is_builtin,
           c.is_enabled,
           c.revision,
           c.builtin_digest,
           EXISTS (SELECT 1 FROM email_templates h WHERE h.template_code=c.template_code) AS has_versions,
           c.created_at AS catalog_created_at,
           c.updated_at,
           c.disabled_at,
           c.disabled_by,
           et.version,
           et.subject_template,
           et.is_active,
           et.created_at
    FROM email_template_catalog c
    LEFT JOIN email_templates et
      ON et.template_code = c.template_code
     AND et.is_active = TRUE
     AND et.version = (
         SELECT MAX(active_et.version)
         FROM email_templates active_et
         WHERE active_et.template_code = c.template_code
           AND active_et.is_active = TRUE
     )
    ORDER BY c.template_code ASC;
END$$

-- Version history for one code (metadata only; newest first).
DROP PROCEDURE IF EXISTS sp_email_template_versions$$
CREATE PROCEDURE sp_email_template_versions(
    IN p_template_code VARCHAR(100)
)
BEGIN
    SELECT template_code, version, subject_template, is_active, created_at
    FROM email_templates
    WHERE template_code = p_template_code
    ORDER BY version DESC;
END$$

-- Fetch the full bodies of one specific version (for diff/preview/rollback UI).
DROP PROCEDURE IF EXISTS sp_email_template_get_version$$
CREATE PROCEDURE sp_email_template_get_version(
    IN p_template_code VARCHAR(100),
    IN p_version INT
)
BEGIN
    SELECT template_code, version, subject_template, html_template, text_template,
           is_active, created_at
    FROM email_templates
    WHERE template_code = p_template_code
      AND version = p_version
    LIMIT 1;
END$$

-- Create a dynamic internal template code and its initial active version.
DROP PROCEDURE IF EXISTS sp_email_template_create_dynamic$$
CREATE PROCEDURE sp_email_template_create_dynamic(
    IN p_id VARCHAR(64),
    IN p_template_code VARCHAR(100),
    IN p_purpose VARCHAR(64),
    IN p_allowed_variables JSON,
    IN p_required_variables JSON,
    IN p_subject_template VARCHAR(255),
    IN p_html_template TEXT,
    IN p_text_template TEXT
)
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    IF p_purpose NOT IN ('delivery_operation','security_notification') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'dynamic template purpose is not allowed';
    END IF;

    START TRANSACTION;

    INSERT INTO email_template_catalog (
        template_code, purpose, allowed_variables, required_variables,
        is_builtin, is_enabled, revision, created_at, updated_at
    ) VALUES (
        p_template_code, p_purpose, p_allowed_variables, p_required_variables,
        FALSE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP()
    );

    INSERT INTO email_templates (
        id, template_code, version, subject_template, html_template, text_template,
        is_active, created_at
    ) VALUES (
        p_id, p_template_code, 1, p_subject_template, p_html_template,
        p_text_template, TRUE, UTC_TIMESTAMP()
    );

    COMMIT;

    SELECT p_template_code AS template_code, 1 AS version, TRUE AS is_active, TRUE AS is_enabled, 1 AS revision;
END$$

-- Save a new version and make it the single active one, atomically.
DROP PROCEDURE IF EXISTS sp_email_template_save_and_activate$$
CREATE PROCEDURE sp_email_template_save_and_activate(
    IN p_id VARCHAR(64),
    IN p_template_code VARCHAR(100),
    IN p_subject_template VARCHAR(255),
    IN p_html_template TEXT,
    IN p_text_template TEXT,
    IN p_expected_revision INT
)
proc: BEGIN
    DECLARE v_next_version INT DEFAULT 1;
    DECLARE v_revision INT DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    SELECT revision
      INTO v_revision
    FROM email_template_catalog
    WHERE template_code = p_template_code
    LIMIT 1
    FOR UPDATE;

    IF v_revision IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'email template code not found';
    END IF;

    IF p_expected_revision IS NOT NULL AND v_revision <> p_expected_revision THEN
        ROLLBACK;
        SELECT 'revision_conflict' AS request_status;
        LEAVE proc;
    END IF;

    -- Lock existing rows for this code to serialise concurrent saves; the
    -- UNIQUE(template_code, version) key is the backstop on the empty-table race.
    SELECT COALESCE(MAX(version), 0) + 1
      INTO v_next_version
    FROM email_templates
    WHERE template_code = p_template_code
    FOR UPDATE;

    UPDATE email_templates
       SET is_active = FALSE
     WHERE template_code = p_template_code
       AND is_active = TRUE;

    INSERT INTO email_templates (
        id, template_code, version, subject_template, html_template, text_template,
        is_active, created_at
    ) VALUES (
        p_id, p_template_code, v_next_version, p_subject_template, p_html_template,
        p_text_template, TRUE, UTC_TIMESTAMP()
    );

    UPDATE email_template_catalog
       SET is_enabled = TRUE,
           revision = revision + 1,
           updated_at = UTC_TIMESTAMP(),
           disabled_at = NULL,
           disabled_by = NULL
     WHERE template_code = p_template_code;

    COMMIT;

    SELECT p_template_code AS template_code, v_next_version AS version, TRUE AS is_active, TRUE AS is_enabled, v_revision + 1 AS revision;
END$$

-- Disable a template without deleting catalog or version history.
DROP PROCEDURE IF EXISTS sp_email_template_disable$$
CREATE PROCEDURE sp_email_template_disable(
    IN p_template_code VARCHAR(100),
    IN p_disabled_by VARCHAR(64)
)
BEGIN
    DECLARE v_revision INT DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    SELECT revision
      INTO v_revision
    FROM email_template_catalog
    WHERE template_code = p_template_code
    LIMIT 1
    FOR UPDATE;

    IF v_revision IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'email template code not found';
    END IF;

    UPDATE email_template_catalog
       SET is_enabled = FALSE,
           revision = revision + 1,
           updated_at = UTC_TIMESTAMP(),
           disabled_at = UTC_TIMESTAMP(),
           disabled_by = p_disabled_by
     WHERE template_code = p_template_code;

    COMMIT;

    SELECT p_template_code AS template_code, FALSE AS is_enabled, v_revision + 1 AS revision;
END$$

-- Re-activate an existing prior version (rollback), atomically single-active.
DROP PROCEDURE IF EXISTS sp_email_template_rollback$$
CREATE PROCEDURE sp_email_template_rollback(
    IN p_template_code VARCHAR(100),
    IN p_version INT
)
BEGIN
    DECLARE v_exists INT DEFAULT 0;
    DECLARE v_revision INT DEFAULT NULL;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    SELECT revision
      INTO v_revision
    FROM email_template_catalog
    WHERE template_code = p_template_code
    LIMIT 1
    FOR UPDATE;

    IF v_revision IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'email template code not found';
    END IF;

    SELECT COUNT(*)
      INTO v_exists
    FROM email_templates
    WHERE template_code = p_template_code
      AND version = p_version
    FOR UPDATE;

    IF v_exists = 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'email template version not found';
    END IF;

    UPDATE email_templates
       SET is_active = FALSE
     WHERE template_code = p_template_code
       AND is_active = TRUE;

    UPDATE email_templates
       SET is_active = TRUE
     WHERE template_code = p_template_code
       AND version = p_version;

    UPDATE email_template_catalog
       SET is_enabled = TRUE,
           revision = revision + 1,
           updated_at = UTC_TIMESTAMP(),
           disabled_at = NULL,
           disabled_by = NULL
     WHERE template_code = p_template_code;

    COMMIT;

    SELECT p_template_code AS template_code, p_version AS version, TRUE AS is_active, TRUE AS is_enabled, v_revision + 1 AS revision;
END$$

DELIMITER ;

-- ===================================================================================
-- EMAIL ACTIVATION STORED PROCEDURES COMPLETE
-- ===================================================================================
SELECT 'Email activation stored procedures created!' AS status,
       '29 procedures for email lifecycle, reset links, outbox delivery, Patreon proof, webhooks, idempotency, retention, anonymization, and catalog-backed DB-managed templates' AS details;
