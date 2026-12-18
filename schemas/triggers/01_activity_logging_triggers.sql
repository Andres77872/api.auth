-- ===================================================================================
-- Activity Logging Triggers - Part 1: Core Entities
-- GROUPS OF GROUPS Architecture
-- ===================================================================================
-- Automatic triggers to log all CRUD operations for activity tracking
-- MySQL Database
-- ===================================================================================

USE magic_auth;

DELIMITER //

-- ===================================================================================
-- USERS TABLE TRIGGERS
-- ===================================================================================

-- The one user_registration row for every new account, whatever created it: POST
-- /auth/register, the admin and root creation routes, OAuth provisioning or a script.
-- The registration route writes no row of its own. The actor is the creator; an account
-- with no creator (self-registration, OAuth sign-up) is its own actor.
DROP TRIGGER IF EXISTS trg_after_user_insert//
CREATE TRIGGER trg_after_user_insert AFTER INSERT ON users FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, user_id, activity_type, details, target_user_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        COALESCE(NEW.created_by, NEW.id),
        'user_registration',
        CONCAT('User created: ', NEW.username, ' (', NEW.user_type, ')'),
        NEW.id,
        JSON_OBJECT('user_hash', NEW.user_hash, 'username', NEW.username, 'user_type', NEW.user_type),
        'info',
        NOW()
    );
END//

-- updated_at records account changes. sp_update_last_login stamps every successful
-- sign-in, and that stamp is not an account change, so an update whose only change is
-- last_login leaves updated_at alone. This trigger lives here, not with the other
-- updated_at triggers in tables/04_add_constraints.sql, because scripts/schema_sync.py
-- re-applies this file and because trg_after_user_update below must use the same test.
DROP TRIGGER IF EXISTS tr_users_updated_at//
CREATE TRIGGER tr_users_updated_at BEFORE UPDATE ON users FOR EACH ROW
BEGIN
    DECLARE v_only_last_login BOOLEAN;

    -- Same test as trg_after_user_update.
    SET v_only_last_login = (
        NOT (OLD.last_login <=> NEW.last_login)
        AND (BINARY OLD.id <=> BINARY NEW.id)
        AND (BINARY OLD.user_hash <=> BINARY NEW.user_hash)
        AND (BINARY OLD.username <=> BINARY NEW.username)
        AND (BINARY OLD.password_hash <=> BINARY NEW.password_hash)
        AND (OLD.auth_generation <=> NEW.auth_generation)
        AND (OLD.preserved_session <=> NEW.preserved_session)
        AND (OLD.auth_cleanup_after <=> NEW.auth_cleanup_after)
        AND (OLD.auth_cleanup_attempts <=> NEW.auth_cleanup_attempts)
        AND (OLD.user_type <=> NEW.user_type)
        AND (BINARY OLD.role_id <=> BINARY NEW.role_id)
        AND (OLD.created_at <=> NEW.created_at)
        AND (BINARY OLD.created_by <=> BINARY NEW.created_by)
        AND (OLD.is_active <=> NEW.is_active)
    );

    IF NOT v_only_last_login THEN
        SET NEW.updated_at = NOW();
    END IF;
END//

DROP TRIGGER IF EXISTS trg_after_user_update//
CREATE TRIGGER trg_after_user_update AFTER UPDATE ON users FOR EACH ROW
BEGIN
    DECLARE v_activity_type VARCHAR(50);
    DECLARE v_only_last_login BOOLEAN;

    -- sp_update_last_login stamps every successful sign-in, and the sign-in already has
    -- its own activity row (user_login, oauth_login_succeeded). An update whose only
    -- change is last_login is not an account change, so it gets no user_update row.
    -- tr_users_updated_at above uses the same test. Both compare every users column
    -- except last_login and updated_at, which that trigger maintains, so a new column
    -- must be added to both. Text columns compare as BINARY because the table
    -- collation ignores case.
    SET v_only_last_login = (
        NOT (OLD.last_login <=> NEW.last_login)
        AND (BINARY OLD.id <=> BINARY NEW.id)
        AND (BINARY OLD.user_hash <=> BINARY NEW.user_hash)
        AND (BINARY OLD.username <=> BINARY NEW.username)
        AND (BINARY OLD.password_hash <=> BINARY NEW.password_hash)
        AND (OLD.auth_generation <=> NEW.auth_generation)
        AND (OLD.preserved_session <=> NEW.preserved_session)
        AND (OLD.auth_cleanup_after <=> NEW.auth_cleanup_after)
        AND (OLD.auth_cleanup_attempts <=> NEW.auth_cleanup_attempts)
        AND (OLD.user_type <=> NEW.user_type)
        AND (BINARY OLD.role_id <=> BINARY NEW.role_id)
        AND (OLD.created_at <=> NEW.created_at)
        AND (BINARY OLD.created_by <=> BINARY NEW.created_by)
        AND (OLD.is_active <=> NEW.is_active)
    );

    IF NOT v_only_last_login THEN
        SET v_activity_type = CASE
            WHEN NEW.user_type != OLD.user_type THEN 'user_type_changed'
            WHEN NEW.is_active != OLD.is_active THEN 'user_status_change'
            ELSE 'user_update'
        END;

        INSERT INTO activity_logs (id, user_id, activity_type, details, target_user_id, metadata, severity_level, created_at)
        VALUES (
            CONCAT('act-log-', UUID()),
            NEW.id,
            v_activity_type,
            CONCAT('User updated: ', NEW.username, ' - ', v_activity_type),
            NEW.id,
            JSON_OBJECT(
                'old', JSON_OBJECT('user_type', OLD.user_type, 'is_active', OLD.is_active),
                'new', JSON_OBJECT('user_type', NEW.user_type, 'is_active', NEW.is_active)
            ),
            'info',
            NOW()
        );
    END IF;
END//

DROP TRIGGER IF EXISTS trg_after_user_delete//
CREATE TRIGGER trg_after_user_delete AFTER DELETE ON users FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, target_user_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'user_deleted',
        CONCAT('User deleted: ', OLD.username),
        OLD.id,
        JSON_OBJECT('user_hash', OLD.user_hash, 'username', OLD.username),
        'warning',
        NOW()
    );
END//

-- ===================================================================================
-- PROJECTS TABLE TRIGGERS
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_after_project_insert//
CREATE TRIGGER trg_after_project_insert AFTER INSERT ON projects FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, user_id, activity_type, details, project_id, affected_project_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        NEW.created_by,
        'project_creation',
        CONCAT('Project created: ', NEW.project_name),
        NEW.id,
        NEW.id,
        JSON_OBJECT('project_hash', NEW.project_hash, 'project_name', NEW.project_name, 'owner_id', NEW.owner_id),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_project_update//
CREATE TRIGGER trg_after_project_update AFTER UPDATE ON projects FOR EACH ROW
BEGIN
    DECLARE v_activity_type VARCHAR(50);
    SET v_activity_type = CASE
        WHEN NEW.archived = TRUE AND OLD.archived = FALSE THEN 'project_archived'
        WHEN NEW.archived = FALSE AND OLD.archived = TRUE THEN 'project_unarchived'
        WHEN NEW.owner_id != OLD.owner_id THEN 'project_ownership_transferred'
        ELSE 'project_update'
    END;
    
    INSERT INTO activity_logs (id, user_id, activity_type, details, project_id, affected_project_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        NEW.id,
        v_activity_type,
        CONCAT('Project ', v_activity_type, ': ', NEW.project_name),
        NEW.id,
        IF(OLD.id <=> NEW.id, NEW.id, NULL),
        JSON_OBJECT(
            'old', JSON_OBJECT('archived', OLD.archived, 'owner_id', OLD.owner_id),
            'new', JSON_OBJECT('archived', NEW.archived, 'owner_id', NEW.owner_id)
        ),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_project_delete//
CREATE TRIGGER trg_after_project_delete AFTER DELETE ON projects FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, project_id, affected_project_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'project_delete',
        CONCAT('Project deleted: ', OLD.project_name),
        OLD.id,
        OLD.id,
        JSON_OBJECT('project_hash', OLD.project_hash, 'project_name', OLD.project_name),
        'warning',
        NOW()
    );
END//

-- ===================================================================================
-- USER_GROUPS TABLE TRIGGERS
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_after_user_group_insert//
CREATE TRIGGER trg_after_user_group_insert AFTER INSERT ON user_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, user_id, activity_type, details, user_group_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        NEW.created_by,
        'group_creation',
        CONCAT('User group created: ', NEW.group_name),
        NEW.id,
        JSON_OBJECT('group_hash', NEW.group_hash, 'group_name', NEW.group_name, 'is_root', NEW.parent_group_id IS NULL),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_user_group_update//
CREATE TRIGGER trg_after_user_group_update AFTER UPDATE ON user_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, user_group_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'group_update',
        CONCAT('User group updated: ', NEW.group_name),
        NEW.id,
        JSON_OBJECT(
            'old', JSON_OBJECT('group_name', OLD.group_name, 'is_active', OLD.is_active),
            'new', JSON_OBJECT('group_name', NEW.group_name, 'is_active', NEW.is_active)
        ),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_user_group_delete//
CREATE TRIGGER trg_after_user_group_delete AFTER DELETE ON user_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, user_group_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'group_delete',
        CONCAT('User group deleted: ', OLD.group_name),
        OLD.id,
        JSON_OBJECT('group_hash', OLD.group_hash, 'group_name', OLD.group_name),
        'warning',
        NOW()
    );
END//

-- ===================================================================================
-- PROJECT_GROUPS TABLE TRIGGERS
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_after_project_group_insert//
CREATE TRIGGER trg_after_project_group_insert AFTER INSERT ON project_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, user_id, activity_type, details, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        NEW.created_by,
        'project_group_creation',
        CONCAT('Project group created: ', NEW.group_name),
        JSON_OBJECT('group_hash', NEW.group_hash, 'group_name', NEW.group_name),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_project_group_update//
CREATE TRIGGER trg_after_project_group_update AFTER UPDATE ON project_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'project_group_update',
        CONCAT('Project group updated: ', NEW.group_name),
        JSON_OBJECT(
            'old', JSON_OBJECT('group_name', OLD.group_name, 'is_active', OLD.is_active),
            'new', JSON_OBJECT('group_name', NEW.group_name, 'is_active', NEW.is_active)
        ),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_project_group_delete//
CREATE TRIGGER trg_after_project_group_delete AFTER DELETE ON project_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'project_group_delete',
        CONCAT('Project group deleted: ', OLD.group_name),
        JSON_OBJECT('group_hash', OLD.group_hash, 'group_name', OLD.group_name),
        'warning',
        NOW()
    );
END//

-- ===================================================================================
-- USER_GROUP_MEMBERS TABLE TRIGGERS
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_after_ugm_insert//
CREATE TRIGGER trg_after_ugm_insert AFTER INSERT ON user_group_members FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, user_id, activity_type, details, target_user_id, user_group_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        NEW.assigned_by,
        'user_group_assign',
        'User assigned to group',
        NEW.user_id,
        NEW.user_group_id,
        JSON_OBJECT('user_id', NEW.user_id, 'user_group_id', NEW.user_group_id),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_ugm_update//
CREATE TRIGGER trg_after_ugm_update AFTER UPDATE ON user_group_members FOR EACH ROW
BEGIN
    IF NEW.is_active = FALSE AND OLD.is_active = TRUE THEN
        INSERT INTO activity_logs (id, user_id, activity_type, details, target_user_id, user_group_id, metadata, severity_level, created_at)
        VALUES (
            CONCAT('act-log-', UUID()),
            NEW.removed_by,
            'user_group_remove',
            'User removed from group',
            NEW.user_id,
            NEW.user_group_id,
            JSON_OBJECT('user_id', NEW.user_id, 'user_group_id', NEW.user_group_id),
            'warning',
            NOW()
        );
    END IF;
END//

DROP TRIGGER IF EXISTS trg_after_ugm_delete//
CREATE TRIGGER trg_after_ugm_delete AFTER DELETE ON user_group_members FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, target_user_id, user_group_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'user_group_remove',
        'User membership deleted from group',
        OLD.user_id,
        OLD.user_group_id,
        JSON_OBJECT('user_id', OLD.user_id, 'user_group_id', OLD.user_group_id),
        'warning',
        NOW()
    );
END//

-- ===================================================================================
-- PROJECT_GROUP_MEMBERS TABLE TRIGGERS
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_after_pgm_insert//
CREATE TRIGGER trg_after_pgm_insert AFTER INSERT ON project_group_members FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, user_id, activity_type, details, project_id, affected_project_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        NEW.assigned_by,
        'project_group_assign',
        'Project assigned to project group',
        NEW.project_id,
        NEW.project_id,
        JSON_OBJECT('project_id', NEW.project_id, 'project_group_id', NEW.project_group_id),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_pgm_update//
CREATE TRIGGER trg_after_pgm_update AFTER UPDATE ON project_group_members FOR EACH ROW
BEGIN
    IF NEW.is_active = FALSE AND OLD.is_active = TRUE THEN
        INSERT INTO activity_logs (id, user_id, activity_type, details, project_id, affected_project_id, metadata, severity_level, created_at)
        VALUES (
            CONCAT('act-log-', UUID()),
            NEW.removed_by,
            'project_group_remove',
            'Project removed from project group',
            NEW.project_id,
            IF(OLD.project_id <=> NEW.project_id, NEW.project_id, NULL),
            JSON_OBJECT('project_id', NEW.project_id, 'project_group_id', NEW.project_group_id),
            'warning',
            NOW()
        );
    END IF;
END//

DROP TRIGGER IF EXISTS trg_after_pgm_delete//
CREATE TRIGGER trg_after_pgm_delete AFTER DELETE ON project_group_members FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, project_id, affected_project_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'project_group_remove',
        'Project membership deleted from project group',
        OLD.project_id,
        OLD.project_id,
        JSON_OBJECT('project_id', OLD.project_id, 'project_group_id', OLD.project_group_id),
        'warning',
        NOW()
    );
END//

-- ===================================================================================
-- USER_GROUP_PROJECT_GROUPS TABLE TRIGGERS (GROUPS OF GROUPS)
-- ===================================================================================

DROP TRIGGER IF EXISTS trg_after_ugpg_insert//
CREATE TRIGGER trg_after_ugpg_insert AFTER INSERT ON user_group_project_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, user_id, activity_type, details, user_group_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        NEW.granted_by,
        'user_group_project_group_access_granted',
        'User group granted access to project group',
        NEW.user_group_id,
        JSON_OBJECT('user_group_id', NEW.user_group_id, 'project_group_id', NEW.project_group_id),
        'info',
        NOW()
    );
END//

DROP TRIGGER IF EXISTS trg_after_ugpg_update//
CREATE TRIGGER trg_after_ugpg_update AFTER UPDATE ON user_group_project_groups FOR EACH ROW
BEGIN
    IF NEW.is_active = FALSE AND OLD.is_active = TRUE THEN
        INSERT INTO activity_logs (id, user_id, activity_type, details, user_group_id, metadata, severity_level, created_at)
        VALUES (
            CONCAT('act-log-', UUID()),
            NEW.revoked_by,
            'user_group_project_group_access_revoked',
            'User group access revoked from project group',
            NEW.user_group_id,
            JSON_OBJECT('user_group_id', NEW.user_group_id, 'project_group_id', NEW.project_group_id),
            'warning',
            NOW()
        );
    END IF;
END//

DROP TRIGGER IF EXISTS trg_after_ugpg_delete//
CREATE TRIGGER trg_after_ugpg_delete AFTER DELETE ON user_group_project_groups FOR EACH ROW
BEGIN
    INSERT INTO activity_logs (id, activity_type, details, user_group_id, metadata, severity_level, created_at)
    VALUES (
        CONCAT('act-log-', UUID()),
        'user_group_project_group_access_revoked',
        'User group project group access deleted',
        OLD.user_group_id,
        JSON_OBJECT('user_group_id', OLD.user_group_id, 'project_group_id', OLD.project_group_id),
        'warning',
        NOW()
    );
END//

DELIMITER ;

SELECT 'Core entity activity logging triggers created!' as status;
