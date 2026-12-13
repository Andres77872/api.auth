-- The issuer owns application registrations and audience bindings. Only the local
-- resource owns tool policies. Secrets are random and persisted as SHA-256 digests.
CREATE TABLE IF NOT EXISTS mcp_oauth_resources (
    resource_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    audience VARCHAR(2048) NOT NULL,
    audience_digest BINARY(32) NOT NULL UNIQUE,
    display_name VARCHAR(160) NOT NULL,
    project_hashes JSON NOT NULL,
    admin_only BOOLEAN NOT NULL DEFAULT FALSE,
    secret_digest CHAR(64) CHARACTER SET ascii NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mcp_oauth_clients (
    client_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    display_name VARCHAR(160) NOT NULL,
    redirect_uris JSON NOT NULL,
    resource_ids JSON NOT NULL,
    secret_digest CHAR(64) CHARACTER SET ascii NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 1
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
