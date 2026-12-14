-- The issuer owns application registrations and audience bindings. Only the local
-- resource owns tool policies. Secrets are random and persisted as SHA-256 digests.
CREATE TABLE IF NOT EXISTS mcp_oauth_resources (
    resource_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    audience VARCHAR(2048) NOT NULL,
    audience_digest BINARY(32) NOT NULL UNIQUE,
    display_name VARCHAR(160) NOT NULL,
    project_hashes JSON NOT NULL,
    admin_only BOOLEAN NOT NULL DEFAULT FALSE,
    profiles JSON NULL,
    non_revoking_edits BIGINT UNSIGNED NULL,
    secret_digest CHAR(64) CHARACTER SET ascii NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mcp_oauth_clients (
    client_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    display_name VARCHAR(160) NOT NULL,
    redirect_uris JSON NOT NULL,
    resource_ids JSON NOT NULL,
    non_revoking_edits BIGINT UNSIGNED NULL,
    secret_digest CHAR(64) CHARACTER SET ascii NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Security generation = revision - non_revoking_edits. Only the new catalog can
-- exempt a change, so a write from an old replica still revokes its prior grants.
-- A removed link is a tombstone. Re-enabling it advances the same revision.
CREATE TABLE IF NOT EXISTS mcp_oauth_bindings (
    binding_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    client_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    resource_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    profile VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NULL,
    legacy_key VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NULL,
    legacy_shared BOOLEAN NOT NULL DEFAULT FALSE,
    initial_client_revision BIGINT UNSIGNED NULL,
    initial_resource_revision BIGINT UNSIGNED NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
    UNIQUE KEY uq_mcp_binding (client_id, resource_id),
    KEY idx_mcp_binding_resource (resource_id, enabled),
    CONSTRAINT fk_mcp_binding_client FOREIGN KEY (client_id)
        REFERENCES mcp_oauth_clients(client_id) ON DELETE CASCADE,
    CONSTRAINT fk_mcp_binding_resource FOREIGN KEY (resource_id)
        REFERENCES mcp_oauth_resources(resource_id) ON DELETE CASCADE,
    CHECK (legacy_shared = FALSE OR legacy_key IS NOT NULL)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mcp_internal_tool_policies (
    tool_name VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    required_permissions JSON NOT NULL,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Only the built-in resource owns these controls. An application registered
-- with the issuer receives no access to the assistant through registration.
CREATE TABLE IF NOT EXISTS mcp_internal_settings (
    singleton TINYINT UNSIGNED PRIMARY KEY CHECK (singleton = 1),
    client_ids JSON NOT NULL,
    enabled_skills JSON NOT NULL,
    mutations_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
