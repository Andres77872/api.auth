-- ===================================================================================
-- Email Activation and Transactional Auth Email Tables
-- ===================================================================================
-- Canonical stores for user email identity, hash-only link tokens, durable email
-- outbox messages, delivery attempts, suppressions, idempotency, and transactional
-- auth templates.
--
-- Source of truth: user_emails. Account summaries derive the activated primary address.
-- Token posture: split-token lookup_id.secret in URLs; only BINARY(32) HMAC hashes are
-- persisted in user_email_link_tokens.
-- ===================================================================================

USE magic_auth;

SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;

-- =================== USER_EMAILS TABLE ===================
-- Authoritative account email identity and lifecycle state.
CREATE TABLE IF NOT EXISTS user_emails (
    id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    email_normalized VARCHAR(255) NOT NULL,
    email_hash BINARY(32) NOT NULL,
    email_masked VARCHAR(255) NOT NULL,
    status ENUM('pending','activated','removed','suppressed') NOT NULL DEFAULT 'pending',
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    added_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    activated_at DATETIME NULL,
    removed_at DATETIME NULL,
    last_activation_sent_at DATETIME NULL,
    created_by VARCHAR(64) NULL,
    updated_at DATETIME NULL,

    -- MySQL unique indexes permit multiple NULLs. These generated columns enforce:
    -- - global uniqueness only for active activated normalized email identities;
    -- - at most one active primary email per user.
    -- They MUST be VIRTUAL (not STORED): user_id carries an ON DELETE/UPDATE CASCADE
    -- foreign key, and MySQL forbids cascade/SET NULL referential actions on a base
    -- column of a STORED generated column (errno 1215). InnoDB still supports the
    -- UNIQUE indexes below on virtual columns, so the invariants are preserved.
    active_activated_email VARCHAR(255)
        GENERATED ALWAYS AS (
            CASE
                WHEN status = 'activated' AND removed_at IS NULL THEN email_normalized
                ELSE NULL
            END
        ) VIRTUAL,
    primary_user_id VARCHAR(64)
        GENERATED ALWAYS AS (
            CASE
                WHEN status = 'activated' AND removed_at IS NULL AND is_primary = TRUE THEN user_id
                ELSE NULL
            END
        ) VIRTUAL,

    PRIMARY KEY (id),
    UNIQUE KEY uk_user_emails_active_activated_email (active_activated_email),
    UNIQUE KEY uk_user_emails_one_primary (primary_user_id),
    INDEX idx_user_emails_user_status (user_id, status, removed_at),
    INDEX idx_user_emails_hash (email_hash),
    INDEX idx_user_emails_normalized (email_normalized),
    CONSTRAINT fk_user_emails_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_user_emails_created_by FOREIGN KEY (created_by)
        REFERENCES users(id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =================== USER_EMAIL_LINK_TOKENS TABLE ===================
-- Hash-only split tokens for email activation and password reset links.
-- Reset token_hash values additionally bind the application HMAC to a digest of
-- users.id/password_hash (password-reset:v2); activation verifiers remain unbound.
CREATE TABLE IF NOT EXISTS user_email_link_tokens (
    id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    user_email_id VARCHAR(64) NULL,
    purpose ENUM('email_activation','password_reset','admin_password_reset') NOT NULL,
    lookup_id VARCHAR(32) NOT NULL,
    token_hash BINARY(32) NOT NULL,
    auth_generation BIGINT UNSIGNED NOT NULL DEFAULT 1,
    token_fingerprint CHAR(12) NOT NULL,
    expires_at DATETIME NOT NULL,
    consumed_at DATETIME NULL,
    consumed_ip_hash BINARY(32) NULL,
    consumed_user_agent_hash BINARY(32) NULL,
    revoked_at DATETIME NULL,
    revocation_reason VARCHAR(64) NULL,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    created_ip_hash BINARY(32) NULL,

    PRIMARY KEY (id),
    UNIQUE KEY uk_email_link_tokens_lookup (lookup_id),
    INDEX idx_email_link_tokens_user_purpose (user_id, purpose, expires_at),
    INDEX idx_email_link_tokens_email_purpose (user_email_id, purpose, expires_at),
    INDEX idx_email_link_tokens_hash (token_hash),
    CONSTRAINT fk_email_link_tokens_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_email_link_tokens_email FOREIGN KEY (user_email_id)
        REFERENCES user_emails(id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =================== EMAIL_MESSAGES TABLE ===================
-- Durable transactional-auth email outbox. Redis may wake workers, but this table is
-- the canonical delivery ledger.
CREATE TABLE IF NOT EXISTS email_messages (
    id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NULL,
    user_email_id VARCHAR(64) NULL,
    token_id VARCHAR(64) NULL,
    purpose ENUM('email_activation','password_reset','admin_password_reset','security_notification','delivery_operation','patreon_link_proof') NOT NULL,
    template_code VARCHAR(100) NOT NULL,
    template_revision INT NULL,
    template_version INT NULL,
    template_digest CHAR(64) NULL,
    recipient_email VARCHAR(255) NULL,
    recipient_hash BINARY(32) NOT NULL,
    recipient_masked VARCHAR(255) NOT NULL,
    provider VARCHAR(50) NOT NULL,
    provider_message_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
    provider_idempotency_key VARCHAR(128) NOT NULL,
    delivery_ref CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
    event_rank TINYINT UNSIGNED NOT NULL DEFAULT 0,
    last_event_at DATETIME(6) NULL,
    last_event_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
    status ENUM('pending','processing','sent','delivered','bounced','complained','suppressed','retry','dead','cancelled') NOT NULL DEFAULT 'pending',
    priority TINYINT NOT NULL DEFAULT 5,
    -- Monotonic projection consumed by batch status readers, independent of updated_at precision.
    status_revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
    status_uncertain TINYINT UNSIGNED NOT NULL DEFAULT 0,
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 8,
    next_attempt_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    claimed_by VARCHAR(128) NULL,
    claim_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
    delivery_phase ENUM('idle','reserved','dispatching','uncertain') NOT NULL DEFAULT 'idle',
    first_dispatch_at DATETIME NULL,
    reconcile_until DATETIME NULL,
    claimed_at DATETIME NULL,
    lease_until DATETIME NULL,
    sent_at DATETIME NULL,
    terminal_at DATETIME NULL,
    last_error_code VARCHAR(100) NULL,
    last_error_message TEXT NULL,
    render_payload_ciphertext LONGBLOB NULL,
    delivery_envelope LONGBLOB NULL,
    payload_purge_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    updated_at DATETIME NULL,

    PRIMARY KEY (id),
    UNIQUE KEY uk_email_messages_provider_idem (provider, provider_idempotency_key),
    INDEX idx_email_messages_claim (provider, status, next_attempt_at, priority, created_at),
    INDEX idx_email_messages_expired (provider, status, delivery_phase, lease_until),
    INDEX idx_email_reconcile (delivery_phase, reconcile_until),
    INDEX idx_email_token_status (token_id,status),
    UNIQUE KEY uk_email_claim_id (claim_id),
    INDEX idx_email_messages_recipient_hash (recipient_hash, created_at),
    UNIQUE KEY uk_email_messages_provider_message (provider, provider_message_id),
    UNIQUE KEY uk_email_delivery_ref (delivery_ref),
    INDEX idx_email_messages_user (user_id, created_at),
    CONSTRAINT fk_email_messages_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_email_messages_user_email FOREIGN KEY (user_email_id)
        REFERENCES user_emails(id) ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_email_messages_token FOREIGN KEY (token_id)
        REFERENCES user_email_link_tokens(id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =================== EMAIL_DELIVERY_ATTEMPTS TABLE ===================
-- One transport attempt per claim. Provider events have independent receipts.
CREATE TABLE IF NOT EXISTS email_delivery_attempts (
    id VARCHAR(64) NOT NULL,
    email_message_id VARCHAR(64) NOT NULL,
    attempt_no INT NOT NULL,
    provider VARCHAR(50) NOT NULL,
    claim_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    worker_id VARCHAR(128) NOT NULL,
    status ENUM('sent','temporary_failure','permanent_failure','suppressed','cancelled','dispatching','uncertain') NOT NULL,
    requested_outcome VARCHAR(16) NULL,
    outcome VARCHAR(16) NULL,
    closed_at DATETIME NULL,
    late_provider_message_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
    provider_message_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
    error_code VARCHAR(100) NULL,
    error_message TEXT NULL,
    response_metadata JSON NULL,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),

    PRIMARY KEY (id),
    UNIQUE KEY uk_email_attempt_claim (claim_id),
    UNIQUE KEY uk_email_attempt_no (email_message_id, attempt_no),
    INDEX idx_email_attempt_late_response (provider, late_provider_message_id),
    INDEX idx_email_attempt_message_time (email_message_id, created_at),
    CONSTRAINT fk_email_attempt_message FOREIGN KEY (email_message_id)
        REFERENCES email_messages(id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Verified delivery receipts. No provider payload, headers or plaintext mailbox.
CREATE TABLE IF NOT EXISTS email_provider_events (
    provider VARCHAR(50) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    provider_event_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    event_digest BINARY(32) NOT NULL,
    event_type VARCHAR(64) CHARACTER SET ascii NOT NULL,
    occurred_at DATETIME(6) NOT NULL,
    received_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    provider_message_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
    claimed_message_id VARCHAR(64) NULL,
    delivery_ref CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
    recipient_hash BINARY(32) NULL,
    status ENUM('pending','applied','ignored','review') NOT NULL,
    reason VARCHAR(64) NULL,
    duplicate_count INT UNSIGNED NOT NULL DEFAULT 0,
    has_conflict BOOLEAN NOT NULL DEFAULT FALSE,
    next_attempt_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    processing_attempts INT UNSIGNED NOT NULL DEFAULT 0,
    processed_at DATETIME NULL,
    email_message_id VARCHAR(64) NULL,
    PRIMARY KEY (provider,provider_event_id),
    INDEX idx_email_event_due (status,next_attempt_at,received_at),
    INDEX idx_email_event_message (provider,provider_message_id,status),
    INDEX idx_email_event_retention (received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Permanent mutex for emission, dispatch and suppression of the same recipient.
-- Contains only the keyed delivery digest. No user FK or raw address.
CREATE TABLE IF NOT EXISTS email_recipient_controls (
    email_hash BINARY(32) NOT NULL PRIMARY KEY,
    last_used_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP())
) ENGINE=InnoDB;

-- =================== EMAIL_SUPPRESSIONS TABLE ===================
-- Hashed suppression ledger for bounces, complaints, and operational blocks. No
-- plaintext recipient email is stored here.
CREATE TABLE IF NOT EXISTS email_suppressions (
    id VARCHAR(64) NOT NULL,
    email_hash BINARY(32) NOT NULL,
    reason ENUM('hard_bounce','complaint','manual','provider','role_address_block') NOT NULL,
    source VARCHAR(50) NOT NULL,
    provider VARCHAR(50) NULL,
    provider_event_id VARCHAR(255) NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    lifted_at DATETIME NULL,
    metadata JSON NULL,

    PRIMARY KEY (id),
    active_hash BINARY(32) GENERATED ALWAYS AS (IF(is_active,email_hash,NULL)) VIRTUAL,
    UNIQUE KEY uk_email_suppression_active (active_hash, reason),
    INDEX idx_email_suppressions_hash_active (email_hash, is_active),
    INDEX idx_email_suppressions_provider_event (provider, provider_event_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- One opaque operation per internal admission, independent of transport and
-- template publication. Only a committed receipt can disclose a message ID.
CREATE TABLE IF NOT EXISTS email_internal_receipts (
    operation_hash BINARY(32) NOT NULL,
    actor_hash BINARY(32) NOT NULL,
    intent_hash BINARY(32) NOT NULL,
    template_code VARCHAR(100) NOT NULL,
    email_message_id VARCHAR(64) NULL,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    expires_at DATETIME NOT NULL,
    PRIMARY KEY (operation_hash),
    UNIQUE KEY uk_email_internal_message (email_message_id),
    KEY idx_email_internal_expiry (expires_at),
    CONSTRAINT fk_email_internal_message FOREIGN KEY (email_message_id)
        REFERENCES email_messages(id) ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- =================== EMAIL_IDEMPOTENCY_KEYS TABLE ===================
-- Durable local replay authority for public/authenticated email send and consume flows.
CREATE TABLE IF NOT EXISTS email_idempotency_keys (
    id VARCHAR(64) NOT NULL,
    scope VARCHAR(128) NOT NULL,
    key_hash BINARY(32) NOT NULL,
    request_hash BINARY(32) NOT NULL,
    user_id VARCHAR(64) NULL,
    recipient_hash BINARY(32) NULL,
    email_message_id VARCHAR(64) NULL,
    status ENUM('in_progress','complete','conflict','expired') NOT NULL DEFAULT 'in_progress',
    replay_status_code INT NOT NULL DEFAULT 202,
    replay_body JSON NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    completed_at DATETIME NULL,

    PRIMARY KEY (id),
    UNIQUE KEY uk_email_idempotency_scope_key (scope, key_hash),
    INDEX idx_email_idempotency_expiry (expires_at),
    INDEX idx_email_idempotency_user (user_id, created_at),
    INDEX idx_email_idempotency_recipient (recipient_hash, created_at),
    CONSTRAINT fk_email_idem_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_email_idem_message FOREIGN KEY (email_message_id)
        REFERENCES email_messages(id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =================== EMAIL_TEMPLATE_CATALOG TABLE ===================
-- One row per known template code. Dynamic codes are limited by app validation to
-- internal delivery purposes; built-in codes are seeded here and may fall back to
-- in-code defaults when no DB-managed version exists.
CREATE TABLE IF NOT EXISTS email_template_catalog (
    template_code VARCHAR(100) NOT NULL,
    purpose ENUM('email_activation','password_reset','admin_password_reset','security_notification','delivery_operation','patreon_link_proof') NOT NULL,
    allowed_variables JSON NOT NULL,
    required_variables JSON NOT NULL,
    is_builtin BOOLEAN NOT NULL DEFAULT FALSE,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision INT NOT NULL DEFAULT 1,
    builtin_digest CHAR(64) NULL,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),
    updated_at DATETIME NULL,
    disabled_at DATETIME NULL,
    disabled_by VARCHAR(64) NULL,

    PRIMARY KEY (template_code),
    INDEX idx_email_template_catalog_enabled (is_enabled, purpose),
    INDEX idx_email_template_catalog_builtin (is_builtin)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =================== EMAIL_TEMPLATES TABLE ===================
-- Versioned subject/body rows. The catalog owns template availability, dynamic
-- metadata, and revision; this table preserves editable version history.
CREATE TABLE IF NOT EXISTS email_templates (
    id VARCHAR(64) NOT NULL,
    template_code VARCHAR(100) NOT NULL,
    version INT NOT NULL,
    subject_template VARCHAR(255) NOT NULL,
    html_template TEXT NOT NULL,
    text_template TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    active_code VARCHAR(100) GENERATED ALWAYS AS (IF(is_active,template_code,NULL)) VIRTUAL,
    created_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()),

    PRIMARY KEY (id),
    UNIQUE KEY uk_email_template_active (active_code),
    UNIQUE KEY uk_email_template_version (template_code, version),
    INDEX idx_email_template_active (template_code, is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO email_template_catalog (
    template_code, purpose, allowed_variables, required_variables,
    is_builtin, is_enabled, revision, created_at, updated_at
) VALUES
    ('email_activation', 'email_activation',
     JSON_ARRAY('activation_link','app_name','expires_in','recipient_masked','support_email'),
     JSON_ARRAY('activation_link'), TRUE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP()),
    ('password_reset', 'password_reset',
     JSON_ARRAY('app_name','expires_in','recipient_masked','reset_link','support_email'),
     JSON_ARRAY('reset_link'), TRUE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP()),
    ('admin_password_reset', 'admin_password_reset',
     JSON_ARRAY('admin_notice','app_name','expires_in','recipient_masked','reset_link','support_email'),
     JSON_ARRAY('reset_link','admin_notice'), TRUE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP()),
    ('security_notification', 'security_notification',
     JSON_ARRAY('app_name','event_title','message','support_email'),
     JSON_ARRAY('message'), TRUE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP()),
    ('delivery_operation', 'delivery_operation',
     JSON_ARRAY('app_name','status_summary','support_email'),
     JSON_ARRAY('status_summary'), TRUE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP()),
    ('patreon_link_proof', 'patreon_link_proof',
     JSON_ARRAY('app_name','expires_at','expires_in','lookup_id','patreon_link_proof_url','proof_token','recipient_masked','support_email'),
     JSON_ARRAY('patreon_link_proof_url','proof_token'), TRUE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP()),
    ('email_credit_grant_notification', 'delivery_operation',
     JSON_ARRAY('action_url','app_name','credits','expires_at','expires_in','recipient_masked','support_email'),
     JSON_ARRAY('credits','action_url','expires_at'), TRUE, TRUE, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())
ON DUPLICATE KEY UPDATE
    purpose = VALUES(purpose),
    allowed_variables = VALUES(allowed_variables),
    required_variables = VALUES(required_variables),
    is_builtin = TRUE,
    updated_at = UTC_TIMESTAMP();

-- BEGIN GENERATED EMAIL CONTENT
-- Run python scripts/generate_email_seeds.py after modifying built-in templates.
-- Reinstallation must never reactivate or replace an operator's version.
UPDATE email_template_catalog SET builtin_digest = CASE template_code
    WHEN 'admin_password_reset' THEN 'f777c6f5e98137e61b4a810933a4fd51b21b4bcdf01fbde6a080404cd8e80a54'
    WHEN 'delivery_operation' THEN '6ee5ac34e1d86ee3a5b9e727c59c9bf447945314c43a905fb9dd5a917d6d440a'
    WHEN 'email_activation' THEN '50405ad13048a3fe40733bed023c7430f9104326c67247178155131c936d1374'
    WHEN 'password_reset' THEN '89d1909fa7e3e60436194944afa46e1848b746ed233fd3d9c5af707f76e6ab38'
    WHEN 'security_notification' THEN '6cd3df60f7ed3e0f8cad89031f368f2dfb497cb95b8dc252bce64298589bc0e2'
    ELSE NULL END WHERE is_builtin;

INSERT INTO email_templates (
    id, template_code, version, subject_template, html_template, text_template,
    is_active, created_at
) VALUES (
    'tmpl-patreon-link-proof-v1',
    'patreon_link_proof',
    1,
    'Confirm your Patreon link',
    '<!DOCTYPE html><html lang="en" style="margin:0;padding:0;"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="x-apple-disable-message-reformatting" content=""><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>Confirm your Patreon link</title><style>body{margin:0;padding:0;background:#f4f5f7;}a{color:#2563eb;}@media (prefers-color-scheme:dark){.email-bg{background:#0b0d12!important;}.email-card{background:#15181f!important;}.email-heading{color:#f3f4f6!important;}.email-text{color:#d1d5db!important;}.email-muted{color:#9aa4b2!important;}}@media (max-width:620px){.email-container{width:100%!important;}}</style></head><body class="email-bg" style="margin:0;padding:0;background:#f4f5f7;"><div style="display:none;max-height:0;overflow:hidden;mso-hide:all;opacity:0;color:transparent;">Use this one-time proof to confirm your Patreon membership link.</div><div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;</div><table role="presentation" class="email-bg" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;border-collapse:collapse;"><tr><td align="center" style="padding:24px 12px;"><table role="presentation" class="email-container email-card" width="600" cellpadding="0" cellspacing="0" style="width:600px;max-width:600px;background:#ffffff;border-radius:12px;border-collapse:separate;"><tr><td style="padding:32px 36px;"><h1 class="email-heading" style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;font-size:22px;line-height:28px;color:#111827;">Confirm your Patreon link</h1><p class="email-text" style="margin:0 0 16px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#1f2933;">Use the button below to confirm the Patreon membership link requested for $recipient_masked.</p><table role="presentation" cellpadding="0" cellspacing="0" style="margin:24px 0;"><tr><td align="center" bgcolor="#2563eb" style="border-radius:8px;"><a href="$patreon_link_proof_url" style="display:inline-block;padding:13px 30px;font-family:Arial,Helvetica,sans-serif;font-size:16px;font-weight:bold;line-height:20px;color:#ffffff;text-decoration:none;border-radius:8px;">Confirm Patreon link</a></td></tr></table><p class="email-muted" style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#6b7280;">Or copy and paste this link into your browser:</p><p style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:20px;word-break:break-all;"><a href="$patreon_link_proof_url">$patreon_link_proof_url</a></p><p class="email-text" style="margin:0 0 16px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#1f2933;">One-time proof code: <strong>$proof_token</strong></p><p class="email-muted" style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#6b7280;">This proof expires at $expires_at. If you did not request this, you can safely ignore this message.</p></td></tr></table><table role="presentation" class="email-container" width="600" cellpadding="0" cellspacing="0" style="width:600px;max-width:600px;border-collapse:collapse;"><tr><td style="padding:16px 36px 4px;"><p class="email-muted" style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;line-height:18px;color:#9aa4b2;">This is an automated message from $app_name. Please do not reply to this email.</p></td></tr></table></td></tr></table></body></html>',
    'Confirm your Patreon link\n=========================\n\nUse this one-time proof to confirm the Patreon membership link requested for $recipient_masked:\n\n$patreon_link_proof_url\n\nProof code: $proof_token\n\nThis proof expires at $expires_at. If you did not request this, you can safely ignore this message.',
    TRUE,
    UTC_TIMESTAMP()
) ON DUPLICATE KEY UPDATE
    id = id;

INSERT INTO email_templates (
    id, template_code, version, subject_template, html_template, text_template,
    is_active, created_at
) VALUES (
    'tmpl-email-credit-grant-notification-v1',
    'email_credit_grant_notification',
    1,
    'Check your offer for $credits Magic Worlds credits',
    '<!DOCTYPE html><html lang="en" style="margin:0;padding:0;"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="x-apple-disable-message-reformatting" content=""><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>Magic Worlds credits</title><style>body{margin:0;padding:0;background:#f4f5f7;}a{color:#2563eb;}@media (prefers-color-scheme:dark){.email-bg{background:#0b0d12!important;}.email-card{background:#15181f!important;}.email-heading{color:#f3f4f6!important;}.email-text{color:#d1d5db!important;}.email-muted{color:#9aa4b2!important;}}@media (max-width:620px){.email-container{width:100%!important;}}</style></head><body class="email-bg" style="margin:0;padding:0;background:#f4f5f7;"><div style="display:none;max-height:0;overflow:hidden;mso-hide:all;opacity:0;color:transparent;">Check whether this offer is still available in your Magic Worlds profile.</div><div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;</div><table role="presentation" class="email-bg" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;border-collapse:collapse;"><tr><td align="center" style="padding:24px 12px;"><table role="presentation" class="email-container email-card" width="600" cellpadding="0" cellspacing="0" style="width:600px;max-width:600px;background:#ffffff;border-radius:12px;border-collapse:separate;"><tr><td style="padding:32px 36px;"><h1 class="email-heading" style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;font-size:22px;line-height:28px;color:#111827;">Magic Worlds credits</h1><p class="email-text" style="margin:0 0 16px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#1f2933;">A Magic Worlds administrator offered <strong>$credits</strong> credits to $recipient_masked.</p><p class="email-text" style="margin:0 0 16px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#1f2933;">Sign in to Magic Worlds and verify this email address. Open your profile to check availability and your balance. The offer may have expired, been withdrawn or already been claimed.</p><table role="presentation" cellpadding="0" cellspacing="0" style="margin:24px 0;"><tr><td align="center" bgcolor="#2563eb" style="border-radius:8px;"><a href="$action_url" style="display:inline-block;padding:13px 30px;font-family:Arial,Helvetica,sans-serif;font-size:16px;font-weight:bold;line-height:20px;color:#ffffff;text-decoration:none;border-radius:8px;">Check availability</a></td></tr></table><p class="email-muted" style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#6b7280;">Or copy and paste this link into your browser:</p><p style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:20px;word-break:break-all;"><a href="$action_url">$action_url</a></p><p class="email-muted" style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#6b7280;">Expiration: $expires_at</p></td></tr></table><table role="presentation" class="email-container" width="600" cellpadding="0" cellspacing="0" style="width:600px;max-width:600px;border-collapse:collapse;"><tr><td style="padding:16px 36px 4px;"><p class="email-muted" style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;line-height:18px;color:#9aa4b2;">This is an automated message from $app_name. Please do not reply to this email.</p></td></tr></table></td></tr></table></body></html>',
    'Magic Worlds credits\n====================\n\nA Magic Worlds administrator offered $credits credits to $recipient_masked.\n\nSign in to Magic Worlds and verify this email address. Open your profile to check availability and your balance. The offer may have expired, been withdrawn or already been claimed.\n\n$action_url\n\nExpiration: $expires_at',
    TRUE,
    UTC_TIMESTAMP()
) ON DUPLICATE KEY UPDATE
    id = id;
-- END GENERATED EMAIL CONTENT

-- ===================================================================================
-- EMAIL ACTIVATION TABLES COMPLETE
-- ===================================================================================
SELECT 'Email activation tables created successfully!' AS status,
       '11 tables created: email_provider_events, email_recipient_controls, user_emails, user_email_link_tokens, email_messages, email_delivery_attempts, email_suppressions, email_internal_receipts, email_idempotency_keys, email_template_catalog, email_templates; catalog-backed pinned delivery supported' AS details;


-- Account read model: the email summary comes only from an activated primary identity.
CREATE OR REPLACE VIEW v_users AS
SELECT u.id, u.user_hash, u.username,
       (SELECT ue.email_normalized FROM user_emails ue
        WHERE ue.user_id = u.id AND ue.status = 'activated'
          AND ue.removed_at IS NULL AND ue.is_primary = TRUE
        LIMIT 1) AS email,
       u.password_hash, u.user_type, u.role_id, u.created_at, u.last_login,
       u.updated_at, u.created_by, u.is_active, u.auth_generation, u.preserved_session
FROM users u;
