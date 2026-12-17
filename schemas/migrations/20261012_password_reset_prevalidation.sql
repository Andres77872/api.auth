-- Requires the current generation-aware schema. Fresh installs use the canonical procedures.
SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;
DELIMITER $$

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

DELIMITER ;
