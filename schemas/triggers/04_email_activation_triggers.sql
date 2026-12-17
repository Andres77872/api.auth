-- ===================================================================================
-- Email Activation Integrity Triggers
-- ===================================================================================
-- Defensive database-boundary checks for email activation data. Stored procedures own
-- workflow transitions; these triggers enforce invariants that must never be bypassed
-- by ad-hoc writes, and record outbox enqueue / dead-letter activity.
--
-- Privacy posture:
-- - No plaintext token material is logged, copied, or generated here.
-- - users.email is not read here and does not become authoritative.
-- ===================================================================================

USE magic_auth;

DELIMITER //

-- ===================================================================================
-- USER_EMAILS SAFETY
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_user_emails_before_insert//
CREATE TRIGGER trg_user_emails_before_insert BEFORE INSERT ON user_emails FOR EACH ROW
BEGIN
    DECLARE v_active_email_count INT DEFAULT 0;

    SET NEW.email_normalized = LOWER(TRIM(NEW.email_normalized));

    IF NEW.status <> 'activated' AND NEW.is_primary = TRUE THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Only activated email rows may be primary';
    END IF;

    IF NEW.removed_at IS NOT NULL AND NEW.is_primary = TRUE THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Removed email rows may not be primary';
    END IF;

    IF NEW.status IN ('pending','activated') AND NEW.removed_at IS NULL THEN
        SELECT COUNT(*) INTO v_active_email_count
        FROM user_emails
        WHERE user_id = NEW.user_id
          AND status IN ('pending','activated')
          AND removed_at IS NULL;

        IF v_active_email_count >= 5 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'User cannot have more than five active email rows';
        END IF;
    END IF;
END//

DROP TRIGGER IF EXISTS trg_user_emails_before_update//
CREATE TRIGGER trg_user_emails_before_update BEFORE UPDATE ON user_emails FOR EACH ROW
BEGIN
    DECLARE v_active_email_count INT DEFAULT 0;

    SET NEW.email_normalized = LOWER(TRIM(NEW.email_normalized));

    IF NEW.status <> 'activated' AND NEW.is_primary = TRUE THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Only activated email rows may be primary';
    END IF;

    IF NEW.removed_at IS NOT NULL AND NEW.is_primary = TRUE THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Removed email rows may not be primary';
    END IF;

    IF NEW.status IN ('pending','activated') AND NEW.removed_at IS NULL
       AND NOT (OLD.status IN ('pending','activated') AND OLD.removed_at IS NULL) THEN
        SELECT COUNT(*) INTO v_active_email_count
        FROM user_emails
        WHERE user_id = NEW.user_id
          AND id <> OLD.id
          AND status IN ('pending','activated')
          AND removed_at IS NULL;

        IF v_active_email_count >= 5 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'User cannot have more than five active email rows';
        END IF;
    END IF;
END//

-- ===================================================================================
-- HASH-ONLY LINK TOKEN SAFETY
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_email_link_tokens_before_insert//
CREATE TRIGGER trg_email_link_tokens_before_insert BEFORE INSERT ON user_email_link_tokens FOR EACH ROW
BEGIN
    SET NEW.auth_generation = (SELECT auth_generation FROM users WHERE id=NEW.user_id FOR SHARE);
    IF NEW.expires_at <= UTC_TIMESTAMP() THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email link token expiry must be in the future';
    END IF;

    IF OCTET_LENGTH(NEW.token_hash) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email link token hash must be 32 bytes';
    END IF;
END//

DROP TRIGGER IF EXISTS trg_email_link_tokens_before_update//
CREATE TRIGGER trg_email_link_tokens_before_update BEFORE UPDATE ON user_email_link_tokens FOR EACH ROW
BEGIN
    IF OLD.consumed_at IS NOT NULL OR OLD.revoked_at IS NOT NULL THEN
        IF NOT (OLD.consumed_at <=> NEW.consumed_at)
           OR NOT (OLD.revoked_at <=> NEW.revoked_at)
           OR NOT (OLD.revocation_reason <=> NEW.revocation_reason)
           OR OLD.lookup_id <> NEW.lookup_id
           OR OLD.purpose <> NEW.purpose
           OR NOT (OLD.token_hash <=> NEW.token_hash)
           OR OLD.user_id <> NEW.user_id
           OR NOT (OLD.user_email_id <=> NEW.user_email_id) THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Terminal email link token state is immutable';
        END IF;
    END IF;

    IF NEW.expires_at <= NEW.created_at THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email link token expiry must be after creation';
    END IF;
END//

-- ===================================================================================
-- A change in proof validity cancels the matching message in the same transaction.
DROP TRIGGER IF EXISTS trg_email_token_terminal//
CREATE TRIGGER trg_email_token_terminal AFTER UPDATE ON user_email_link_tokens FOR EACH ROW
BEGIN
    IF OLD.revoked_at IS NULL AND OLD.consumed_at IS NULL
       AND (NEW.revoked_at IS NOT NULL OR NEW.consumed_at IS NOT NULL) THEN
        UPDATE email_messages SET status='cancelled', last_error_code='EMAIL_PROOF_CLOSED',
            terminal_at=UTC_TIMESTAMP(), updated_at=UTC_TIMESTAMP()
        WHERE token_id=NEW.id AND status IN ('pending','retry','processing');
    END IF;
END//

-- Both user update procedures (and direct maintenance) can change roles.
-- Invalidate every old access and refresh family in this same transaction,
-- even if the process stops before the post-commit Redis cleanup.
DROP TRIGGER IF EXISTS trg_user_role_generation//
CREATE TRIGGER trg_user_role_generation BEFORE UPDATE ON users FOR EACH ROW
BEGIN
    IF NOT (OLD.user_type <=> NEW.user_type) THEN
        SET NEW.auth_generation = OLD.auth_generation + 1;
        SET NEW.preserved_session = NULL;
    END IF;
END//

DROP TRIGGER IF EXISTS trg_email_user_authority//
CREATE TRIGGER trg_email_user_authority AFTER UPDATE ON users FOR EACH ROW
BEGIN
    IF OLD.auth_generation <> NEW.auth_generation OR OLD.is_active <> NEW.is_active THEN
        UPDATE user_email_link_tokens
        SET revoked_at=UTC_TIMESTAMP(),
            revocation_reason=IF(BINARY OLD.password_hash <> BINARY NEW.password_hash AND NEW.preserved_session IS NULL,
                                 'password_reset','authority_changed')
        WHERE user_id=NEW.id AND consumed_at IS NULL AND revoked_at IS NULL;
        UPDATE patreon_link_proofs SET status='revoked', updated_at=UTC_TIMESTAMP()
        WHERE user_id=NEW.id AND status='pending';
    ELSEIF BINARY OLD.password_hash <> BINARY NEW.password_hash THEN
        UPDATE user_email_link_tokens SET revoked_at=UTC_TIMESTAMP(), revocation_reason='credential_updated'
        WHERE user_id=NEW.id AND purpose IN ('password_reset','admin_password_reset')
          AND consumed_at IS NULL AND revoked_at IS NULL;
    END IF;
    IF OLD.is_active AND NOT NEW.is_active THEN
        UPDATE email_messages SET status='cancelled',last_error_code='EMAIL_USER_INACTIVE',
            terminal_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP()
        WHERE user_id=NEW.id AND status IN ('pending','retry','processing');
    END IF;
END//

-- Cascading SET NULL on user_id must never turn a stale link into an anonymous notice.
DROP TRIGGER IF EXISTS trg_email_user_erasure//
CREATE TRIGGER trg_email_user_erasure BEFORE DELETE ON users FOR EACH ROW
BEGIN
    UPDATE email_messages SET
        last_error_code=IF(status IN ('pending','retry','processing'),'EMAIL_USER_DELETED',last_error_code),
        terminal_at=IF(status IN ('pending','retry','processing'),UTC_TIMESTAMP(),terminal_at),
        recipient_email=NULL, recipient_masked='[erased]',
        recipient_hash=UNHEX(SHA2(CONCAT('erased:',id),256)),
        render_payload_ciphertext=NULL, delivery_envelope=NULL,
        status=IF(status IN ('pending','retry','processing'),'cancelled',status), updated_at=UTC_TIMESTAMP()
    WHERE user_id=OLD.id;
END//

-- EMAIL OUTBOX MESSAGE SAFETY
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_email_messages_before_insert//
CREATE TRIGGER trg_email_messages_before_insert BEFORE INSERT ON email_messages FOR EACH ROW
BEGIN
    DECLARE v_revision INT;
    DECLARE v_version INT;
    DECLARE v_digest CHAR(64);
    DECLARE v_builtin CHAR(64);
    DECLARE v_blocked BOOLEAN;

    SET NEW.status_revision = 1;
    SET NEW.status_uncertain = (NEW.status IN ('processing','dead') AND
        (NEW.delivery_phase='uncertain' OR COALESCE(NEW.last_error_code,'') IN
         ('EMAIL_DELIVERY_UNCERTAIN','EMAIL_RECONCILIATION_EXPIRED')));

    CALL sp_email_lock_recipient(NEW.recipient_hash,v_blocked);
    IF v_blocked THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Email recipient unavailable';
    END IF;

    IF NEW.provider IS NULL OR BINARY NEW.provider NOT IN ('resend', 'mailpit', 'fake') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid delivery provider';
    END IF;
    -- Serialize admission with edits/disable. Internal producers can also supply
    -- the revision they validated before opening this transaction.
    SELECT revision, builtin_digest INTO v_revision, v_builtin
    FROM email_template_catalog
    WHERE template_code=NEW.template_code AND purpose=NEW.purpose AND is_enabled
    FOR SHARE;
    IF v_revision IS NULL OR (NEW.template_revision IS NOT NULL AND NEW.template_revision <> v_revision) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email control unavailable or changed';
    END IF;
    SELECT version, SHA2(CONCAT(subject_template,CHAR(0),html_template,CHAR(0),text_template),256)
      INTO v_version, v_digest FROM email_templates
    WHERE template_code=NEW.template_code AND is_active FOR SHARE;
    IF v_version IS NULL AND (v_builtin IS NULL OR v_revision <> 1) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Active email version unavailable';
    END IF;
    SET NEW.delivery_ref = LOWER(HEX(RANDOM_BYTES(16)));
    SET NEW.template_revision = v_revision;
    SET NEW.template_version = COALESCE(v_version, 0);
    SET NEW.template_digest = COALESCE(v_digest, v_builtin);
    IF NEW.payload_purge_at <= UTC_TIMESTAMP() THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email message payload purge time must be in the future';
    END IF;

    IF NEW.max_attempts < 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email message max_attempts must be positive';
    END IF;

    IF NEW.attempt_count < 0 OR NEW.attempt_count > NEW.max_attempts THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email message attempt_count is outside allowed range';
    END IF;
END//

DROP TRIGGER IF EXISTS trg_email_messages_before_update//
CREATE TRIGGER trg_email_messages_before_update BEFORE UPDATE ON email_messages FOR EACH ROW
BEGIN
    IF NEW.max_attempts < 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email message max_attempts must be positive';
    END IF;

    IF NEW.attempt_count < 0 OR NEW.attempt_count > NEW.max_attempts THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Email message attempt_count is outside allowed range';
    END IF;

    IF NOT (OLD.delivery_ref <=> NEW.delivery_ref)
       OR NOT (BINARY OLD.provider <=> BINARY NEW.provider)
       OR NOT (BINARY OLD.provider_idempotency_key <=> BINARY NEW.provider_idempotency_key)
       OR NOT (BINARY OLD.template_code <=> BINARY NEW.template_code)
       OR NOT (OLD.purpose <=> NEW.purpose)
       OR NOT (OLD.template_revision <=> NEW.template_revision)
       OR NOT (OLD.template_version <=> NEW.template_version)
       OR NOT (OLD.template_digest <=> NEW.template_digest) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Immutable email delivery binding';
    END IF;

    IF NEW.status IN ('sent','delivered','bounced','complained','suppressed','dead','cancelled') THEN
        IF OLD.delivery_phase='dispatching' AND NEW.status IN ('cancelled','suppressed') THEN
            SET NEW.attempt_count=LEAST(OLD.max_attempts,OLD.attempt_count+1);
        END IF;
        SET NEW.render_payload_ciphertext = NULL;
        SET NEW.claim_id = NULL;
        SET NEW.claimed_at = NULL;
        SET NEW.claimed_by = NULL;
        SET NEW.delivery_phase = 'idle';
        SET NEW.reconcile_until = NULL;
        SET NEW.delivery_envelope = NULL;
        SET NEW.lease_until = NULL;
    END IF;
    -- A closed reconciliation remains uncertain after retention removes diagnostics.
    SET NEW.status_uncertain = (NEW.status IN ('processing','dead') AND
        (NEW.delivery_phase='uncertain' OR COALESCE(NEW.last_error_code,'') IN
         ('EMAIL_DELIVERY_UNCERTAIN','EMAIL_RECONCILIATION_EXPIRED')
         OR (NEW.status='dead' AND OLD.status_uncertain=1)));
    SET NEW.status_revision = OLD.status_revision +
        IF(NEW.status <> OLD.status OR NEW.status_uncertain <> OLD.status_uncertain, 1, 0);
END//

-- ===================================================================================
-- EMAIL OUTBOX ACTIVITY
-- ===================================================================================
-- Every enqueue path inserts into email_messages, and sp_finalize_email_message can
-- promote a retry to dead on its own, so the outbox row is the one place that sees
-- both events. Details carry ids, purpose, template and error code; never recipients.

DROP TRIGGER IF EXISTS trg_email_messages_after_insert//
CREATE TRIGGER trg_email_messages_after_insert AFTER INSERT ON email_messages FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (
        id, user_id, activity_type, details, target_user_id, metadata, severity_level, created_at
    ) VALUES (
        CONCAT('act-log-', UUID()),
        NULL,
        'email_message_enqueued',
        CONCAT('Email message enqueued: ', NEW.template_code),
        NEW.user_id,
        JSON_OBJECT(
            'email_message_id', NEW.id,
            'purpose', NEW.purpose,
            'template_code', NEW.template_code
        ),
        'info',
        UTC_TIMESTAMP()
    );
END//

DROP TRIGGER IF EXISTS trg_email_messages_after_update//
CREATE TRIGGER trg_email_messages_after_update AFTER UPDATE ON email_messages FOR EACH ROW
BEGIN
    IF OLD.delivery_phase='dispatching' AND NEW.delivery_phase='uncertain' THEN
        UPDATE email_delivery_attempts SET status='uncertain',error_code='EMAIL_DELIVERY_UNCERTAIN'
        WHERE email_message_id=NEW.id AND claim_id=OLD.claim_id AND status='dispatching';
    END IF;
    IF NEW.status IN ('cancelled','suppressed','dead') AND OLD.delivery_phase IN ('dispatching','uncertain') THEN
        UPDATE email_delivery_attempts SET status=IF(NEW.status='dead','uncertain',NEW.status),
            outcome=NEW.status, closed_at=UTC_TIMESTAMP(), error_code=NEW.last_error_code
        WHERE email_message_id=NEW.id AND status IN ('dispatching','uncertain') AND closed_at IS NULL;
    END IF;
    IF NEW.status = 'dead' AND OLD.status <> 'dead' THEN
        INSERT INTO activity_logs (
            id, user_id, activity_type, details, target_user_id, metadata, severity_level, created_at
        ) VALUES (
            CONCAT('act-log-', UUID()),
            NULL,
            'email_message_dead_lettered',
            CONCAT('Email message dead-lettered: ', NEW.template_code),
            NEW.user_id,
            JSON_OBJECT(
                'email_message_id', NEW.id,
                'purpose', NEW.purpose,
                'template_code', NEW.template_code,
                'attempt_count', NEW.attempt_count,
                'error_code', NEW.last_error_code
            ),
            'critical',
            UTC_TIMESTAMP()
        );
    END IF;
END//

DELIMITER ;

-- ===================================================================================
-- EMAIL ACTIVATION TRIGGERS CREATED
-- ===================================================================================
SELECT 'Email activation triggers created!' AS status,
       'Integrity triggers for user_emails, user_email_link_tokens, and email_messages; outbox activity' AS details;
