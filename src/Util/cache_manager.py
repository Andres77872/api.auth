"""
Enhanced Cache Manager for 3-Tier User Type Multi-Project Authentication

This module provides comprehensive caching for:
- User sessions (1 hour TTL)
- Access check results
- Global role permission checks
- User type information

Features:
- Cache-first access checks
- Automatic cache invalidation on user/role changes
- Redis-based storage with proper TTL management
"""

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Iterator, List

from src.Util.auth_constants import (
    AUTH_CHANGE_PASSWORD_RATE_PREFIX as AUTH_PASSWORD_CHANGE_RATE_PREFIX,
    EMAIL_COOLDOWN_PREFIX as AUTH_EMAIL_COOLDOWN_PREFIX,
    EMAIL_IDEMPOTENCY_CACHE_PREFIX as AUTH_EMAIL_IDEMPOTENCY_CACHE_PREFIX,
    EMAIL_RATE_PREFIX as AUTH_EMAIL_RATE_PREFIX,
    EMAIL_WEBHOOK_EVENT_PREFIX as AUTH_EMAIL_WEBHOOK_EVENT_PREFIX,
    EMAIL_WORKER_WAKE_PREFIX as AUTH_EMAIL_WORKER_WAKE_PREFIX,
)
from src.Util.db_config import redis_client

# Configure logging
logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.DEBUG)

# Cache TTL settings (in seconds)
SESSION_TTL = 3600  # 1 hour for sessions
ACCESS_CHECK_TTL = 1800  # 30 minutes for access checks
PERMISSION_CHECK_TTL = 1800  # 30 minutes for permission checks
USER_INFO_TTL = 3600  # 1 hour for user info
VALIDATE_CACHE_TTL = int(os.environ.get("VALIDATE_CACHE_TTL", "30"))  # Phase 2.1: full-session cache TTL in seconds

# Cache key prefixes
SESSION_PREFIX = "session:"
SESSION_FULL_PREFIX = "session_full:"  # Phase 2.1: full EnhancedUserLogin cache
REFRESH_FAMILY_PREFIX = "refresh_family:"
REFRESH_TOKEN_PREFIX = "refresh_token:"
REFRESH_USED_PREFIX = "refresh_used:"
REVOKED_FAMILY_PREFIX = "revoked_family:"
USER_SESSIONS_PREFIX = "user_sessions:"
USER_REFRESH_FAMILIES_PREFIX = "user_refresh_families:"
ACCESS_PREFIX = "access:"
ACCESS_PROJECT_SEPARATOR = "_project:_"
ROLE_PREFIX = "role:"
USER_INFO_PREFIX = "user_info:"
PERMISSION_PREFIX = "permission:"
USER_TYPE_PREFIX = "user_type:"
APIKEY_PREFIX = "apikey:"
EMAIL_RATE_PREFIX = AUTH_EMAIL_RATE_PREFIX
EMAIL_COOLDOWN_PREFIX = AUTH_EMAIL_COOLDOWN_PREFIX
EMAIL_IDEMPOTENCY_CACHE_PREFIX = AUTH_EMAIL_IDEMPOTENCY_CACHE_PREFIX
EMAIL_WEBHOOK_EVENT_PREFIX = AUTH_EMAIL_WEBHOOK_EVENT_PREFIX
EMAIL_WORKER_WAKE_PREFIX = AUTH_EMAIL_WORKER_WAKE_PREFIX
PASSWORD_CHANGE_RATE_PREFIX = AUTH_PASSWORD_CHANGE_RATE_PREFIX

# API key cache TTL (seconds) — short window to balance performance with security
APIKEY_TTL = 60  # 60 seconds


class CacheManager:
    """Enhanced cache manager for authentication system"""

    def __init__(self):
        self.redis = redis_client

    def _iter_keys(self, pattern: str, count: int = 100) -> Iterator[Any]:
        """Iterate keys with SCAN instead of blocking Redis with KEYS."""
        yield from self.redis.scan_iter(match=pattern, count=count)

    def _delete_keys(self, keys: List[Any]) -> int:
        if not keys:
            return 0
        return int(self.redis.delete(*keys))

    def _delete_pattern(self, pattern: str, batch_size: int = 100) -> int:
        return self._delete_keys_in_batches(self._iter_keys(pattern, count=batch_size), batch_size)

    def _delete_keys_in_batches(self, keys: Iterator[Any], batch_size: int = 100) -> int:
        deleted_count = 0
        batch: List[Any] = []

        for key in keys:
            batch.append(key)
            if len(batch) >= batch_size:
                deleted_count += self._delete_keys(batch)
                batch.clear()

        deleted_count += self._delete_keys(batch)
        return deleted_count

    def _count_pattern(self, pattern: str, batch_size: int = 100) -> int:
        return sum(1 for _ in self._iter_keys(pattern, count=batch_size))

    def invalidate_user_sessions(self, user_id: str) -> int:
        deleted = self._delete_user_session_records(SESSION_PREFIX, user_id)
        return deleted + self.invalidate_user_full_sessions(user_id)

    def invalidate_user_full_sessions(self, user_id: str) -> int:
        """Drop the user's derived session records while keeping active access sessions."""
        return self._delete_user_session_records(SESSION_FULL_PREFIX, user_id)

    def _delete_user_session_records(self, prefix: str, user_id: str) -> int:
        deleted = 0
        for key in self._iter_keys(f"{prefix}*", count=100):
            raw = self.redis.get(key)
            if not raw:
                continue
            try:
                record = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                # Malformed records cannot authenticate a session.
                continue
            if isinstance(record, dict) and record.get("user_id") == user_id:
                deleted += int(self.redis.delete(key))
        return deleted

    # =============================================================================
    # CACHE KEY GENERATION
    # =============================================================================

    @staticmethod
    def _generate_cache_key(prefix: str, *args) -> str:
        """Generate a consistent cache key"""
        key_parts = [str(arg) for arg in args]
        return f"{prefix}{'_'.join(key_parts)}"

    @staticmethod
    def _hash_key(key: str) -> str:
        """Generate a hash for long keys"""
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @staticmethod
    def _stable_email_key(prefix: str, namespace: str, *parts: Optional[str]) -> str:
        """Build non-PII Redis keys for email safety primitives.

        Callers pass already-hashed identifiers where possible; this helper also
        hashes the composite to avoid plaintext emails/idempotency keys ending up
        in Redis key names or metrics output.
        """
        clean_parts = [str(part).strip().lower() for part in parts if part is not None]
        material = "|".join([namespace, *clean_parts])
        return f"{prefix}{namespace}:{CacheManager._hash_key(material)}"

    @staticmethod
    def email_rate_key(bucket: str, *parts: Optional[str]) -> str:
        return CacheManager._stable_email_key(EMAIL_RATE_PREFIX, bucket, *parts)

    @staticmethod
    def email_cooldown_key(recipient_hash: str, purpose: str) -> str:
        return CacheManager._stable_email_key(EMAIL_COOLDOWN_PREFIX, purpose, recipient_hash)

    @staticmethod
    def email_idempotency_cache_key(scope: str, key_hash: str) -> str:
        return CacheManager._stable_email_key(EMAIL_IDEMPOTENCY_CACHE_PREFIX, scope, key_hash)

    @staticmethod
    def email_webhook_event_key(provider: str, event_id: str) -> str:
        return CacheManager._stable_email_key(EMAIL_WEBHOOK_EVENT_PREFIX, provider, event_id)

    @staticmethod
    def email_worker_wake_key(worker_name: str = "global") -> str:
        return CacheManager._stable_email_key(EMAIL_WORKER_WAKE_PREFIX, "wake", worker_name)

    @staticmethod
    def password_change_rate_key(bucket: str, *parts: Optional[str]) -> str:
        """Build a non-PII Redis key for authenticated password-change buckets."""

        return CacheManager._stable_email_key(PASSWORD_CHANGE_RATE_PREFIX, bucket, *parts)

    # =============================================================================
    # SESSION MANAGEMENT
    # =============================================================================

    @staticmethod
    def session_key(access_jti: str) -> str:
        return f"{SESSION_PREFIX}{access_jti}"

    @staticmethod
    def session_full_key(access_jti: str) -> str:
        return f"{SESSION_FULL_PREFIX}{access_jti}"

    @staticmethod
    def refresh_family_key(family_id: str) -> str:
        return f"{REFRESH_FAMILY_PREFIX}{family_id}"

    @staticmethod
    def refresh_token_key(refresh_jti: str) -> str:
        return f"{REFRESH_TOKEN_PREFIX}{refresh_jti}"

    @staticmethod
    def refresh_used_key(family_id: str) -> str:
        return f"{REFRESH_USED_PREFIX}{family_id}"

    @staticmethod
    def revoked_family_key(family_id: str) -> str:
        return f"{REVOKED_FAMILY_PREFIX}{family_id}"

    @staticmethod
    def user_sessions_key(user_id: str) -> str:
        return f"{USER_SESSIONS_PREFIX}{user_id}"

    @staticmethod
    def user_refresh_families_key(user_id: str) -> str:
        return f"{USER_REFRESH_FAMILIES_PREFIX}{user_id}"

    def set_json(self, key: str, value: Dict[str, Any], ttl_seconds: int) -> bool:
        try:
            return bool(self.redis.set(key, json.dumps(value, default=str), ex=ttl_seconds))
        except Exception as e:
            logger.error(f"Failed to set JSON cache key {key}: {e}")
            return False

    def get_json(self, key: str) -> Optional[Dict[str, Any]]:
        try:
            raw = self.redis.get(key)
            if not raw:
                return None
            if isinstance(raw, bytes):
                raw = raw.decode()
            return json.loads(raw)
        except Exception as e:
            logger.error(f"Failed to get JSON cache key {key}: {e}")
            return None

    # =============================================================================
    # EMAIL SAFETY PRIMITIVES (rate/cooldown/idempotency/webhook/wake)
    # =============================================================================

    def increment_email_rate_bucket(self, key: str, ttl_seconds: int) -> int:
        """Increment a fixed-window email rate bucket and apply TTL on first hit."""
        count = int(self.redis.incr(key))
        if count == 1:
            self.redis.expire(key, max(1, int(ttl_seconds)))
        return count

    def email_key_ttl(self, key: str) -> int:
        """Return Redis TTL for email primitive keys, normalized to non-negative seconds."""
        ttl = int(self.redis.ttl(key))
        return max(0, ttl)

    def mark_email_cooldown(self, key: str, ttl_seconds: int) -> bool:
        """Mark a resend cooldown without storing recipient plaintext in the key."""
        return bool(self.redis.set(key, "1", ex=max(1, int(ttl_seconds))))

    def set_email_idempotency_replay(self, key: str, value: Dict[str, Any], ttl_seconds: int) -> bool:
        """Cache a non-authoritative replay body; MySQL remains canonical."""
        return self.set_json(key, value, max(1, int(ttl_seconds)))

    def get_email_idempotency_replay(self, key: str) -> Optional[Dict[str, Any]]:
        """Fetch cached email idempotency replay metadata if present."""
        return self.get_json(key)

    def mark_email_webhook_event_seen(self, key: str, ttl_seconds: int) -> bool:
        """Return True only the first time a webhook event key is observed."""
        return bool(self.redis.set(key, "1", ex=max(1, int(ttl_seconds)), nx=True))

    def wake_email_worker(self, worker_name: str = "global", ttl_seconds: int = 30) -> bool:
        """Best-effort Redis wake marker; the DB outbox remains canonical."""
        key = self.email_worker_wake_key(worker_name)
        return bool(self.redis.set(key, "1", ex=max(1, int(ttl_seconds))))

    def delete_access_session(self, access_jti: str) -> int:
        return self._delete_keys([self.session_key(access_jti), self.session_full_key(access_jti)])

    def add_user_session_index(self, user_id: str, access_jti: str, ttl_seconds: int) -> None:
        key = self.user_sessions_key(user_id)
        self.redis.sadd(key, access_jti)
        self.redis.expire(key, ttl_seconds)

    def add_user_refresh_family_index(self, user_id: str, family_id: str, ttl_seconds: int) -> None:
        key = self.user_refresh_families_key(user_id)
        self.redis.sadd(key, family_id)
        self.redis.expire(key, ttl_seconds)

    def set_session(self, access_token: str, session_data: Dict[str, Any]) -> bool:
        """
        Store session data in cache with 1-hour TTL
        
        Args:
            access_token: Session token
            session_data: Session data dictionary
            
        Returns:
            Success status
        """
        try:
            cache_key = f"{SESSION_PREFIX}{access_token}"
            session_json = json.dumps(session_data, default=str)

            result = self.redis.setex(cache_key, SESSION_TTL, session_json)

            if result:
                logger.debug(f"Session cached: {access_token[:8]}... for {SESSION_TTL} seconds")

            return bool(result)

        except Exception as e:
            logger.error(f"Failed to cache session {access_token[:8]}...: {e}")
            return False

    def get_session(self, access_token: str) -> Optional[Dict[str, Any]]:
        """
        Get session data from cache
        
        Args:
            access_token: Session token
            
        Returns:
            Session data or None if not found/expired
        """
        try:
            cache_key = f"{SESSION_PREFIX}{access_token}"
            cached_data = self.redis.get(cache_key)

            if cached_data:
                session_data = json.loads(cached_data)
                logger.debug(f"Session cache hit: {access_token[:8]}...")
                return session_data

            logger.debug(f"Session cache miss: {access_token[:8]}...")
            return None

        except Exception as e:
            logger.error(f"Failed to get session {access_token[:8]}...: {e}")
            return None

    # =============================================================================
    # FULL SESSION CACHE (Phase 2.1) — serialized EnhancedUserLogin
    # =============================================================================

    def set_session_full(self, access_token: str, login_data: 'EnhancedUserLogin') -> bool:
        """
        Serialize full EnhancedUserLogin to Redis with short TTL for cache-first validation.

        Args:
            access_token: Session token
            login_data: EnhancedUserLogin object to cache

        Returns:
            Success status
        """
        try:
            cache_key = f"{SESSION_FULL_PREFIX}{access_token}"
            json_data = login_data.model_dump_json()
            result = self.redis.setex(cache_key, VALIDATE_CACHE_TTL, json_data)
            if result:
                logger.debug(f"Full session cached: {access_token[:8]}... TTL={VALIDATE_CACHE_TTL}s")
            return bool(result)
        except Exception as e:
            logger.error(f"Failed to cache full session {access_token[:8]}...: {e}")
            return False

    def get_session_full(self, access_token: str) -> Optional['EnhancedUserLogin']:
        """
        Deserialize EnhancedUserLogin from Redis full-session cache.

        Args:
            access_token: Session token

        Returns:
            EnhancedUserLogin or None on miss/error
        """
        try:
            cache_key = f"{SESSION_FULL_PREFIX}{access_token}"
            raw = self.redis.get(cache_key)
            if not raw:
                logger.debug(f"Full session cache miss: {access_token[:8]}...")
                return None
            # Handle both bytes (default Redis) and str (decode_responses=True)
            if isinstance(raw, bytes):
                raw = raw.decode()
            from src.Util.Models import EnhancedUserLogin
            login_data = EnhancedUserLogin.model_validate_json(raw)
            logger.debug(f"Full session cache hit: {access_token[:8]}...")
            return login_data
        except Exception as e:
            logger.warning(f"Failed to deserialize full session {access_token[:8]}...: {e}")
            return None

    def invalidate_session(self, access_token: str) -> bool:
        """
        Remove session from cache (both raw session and full EnhancedUserLogin).
        
        Args:
            access_token: Session token
            
        Returns:
            Success status
        """
        try:
            cache_key = f"{SESSION_PREFIX}{access_token}"
            full_key = f"{SESSION_FULL_PREFIX}{access_token}"  # Phase 2.1c
            result = self.redis.delete(cache_key, full_key)

            if result:
                logger.debug(f"Session invalidated: {access_token[:8]}...")

            return bool(result)

        except Exception as e:
            logger.error(f"Failed to invalidate session {access_token[:8]}...: {e}")
            return False

    # =============================================================================
    # ACCESS CHECK CACHING
    # =============================================================================

    @staticmethod
    def _access_check_key(user_id: str, project_id: str) -> str:
        # A plain underscore separates generated IDs. For IDs containing underscores,
        # mark the boundary explicitly while preserving both legacy cleanup patterns.
        separator = ACCESS_PROJECT_SEPARATOR if "_" in str(user_id) or "_" in str(project_id) else "_"
        return f"{ACCESS_PREFIX}{user_id}{separator}{project_id}"

    def set_access_check(self, user_id: str, project_id: str, access_result: Dict[str, Any]) -> bool:
        """
        Cache access check result
        
        Args:
            user_id: User ID
            project_id: Project ID
            access_result: Access check result
            
        Returns:
            Success status
        """
        try:
            cache_key = self._access_check_key(user_id, project_id)
            result_json = json.dumps(access_result, default=str)

            result = self.redis.setex(cache_key, ACCESS_CHECK_TTL, result_json)

            if result:
                logger.debug(f"Access check cached: user_{user_id}_project_{project_id}")

            return bool(result)

        except Exception as e:
            logger.error(f"Failed to cache access check user_{user_id}_project_{project_id}: {e}")
            return False

    def get_access_check(self, user_id: str, project_id: str) -> Optional[Dict[str, Any]]:
        """
        Get cached access check result
        
        Args:
            user_id: User ID
            project_id: Project ID
            
        Returns:
            Cached access result or None
        """
        try:
            cache_key = self._access_check_key(user_id, project_id)
            cached_data = self.redis.get(cache_key)

            if cached_data:
                access_result = json.loads(cached_data)
                logger.debug(f"Access check cache hit: user_{user_id}_project_{project_id}")
                return access_result

            logger.debug(f"Access check cache miss: user_{user_id}_project_{project_id}")
            return None

        except Exception as e:
            logger.error(f"Failed to get access check user_{user_id}_project_{project_id}: {e}")
            return None

    # =============================================================================
    # GLOBAL ROLE PERMISSION CACHING
    # =============================================================================

    def set_permission_check(self, user_id: str, permission: str, has_permission: bool) -> bool:
        """
        Cache global role permission check result
        
        Args:
            user_id: User ID
            permission: Permission name
            has_permission: Whether user has permission
            
        Returns:
            Success status
        """
        try:
            cache_key = f"{PERMISSION_PREFIX}{user_id}_{permission}"

            permission_data = {
                "has_permission": has_permission,
                "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "user_id": user_id,
                "permission": permission
            }

            result_json = json.dumps(permission_data)
            result = self.redis.setex(cache_key, PERMISSION_CHECK_TTL, result_json)

            if result:
                logger.debug(f"Permission check cached: user_{user_id}_{permission}")

            return bool(result)

        except Exception as e:
            logger.error(f"Failed to cache permission check: {e}")
            return False

    def get_permission_check(self, user_id: str, permission: str) -> Optional[bool]:
        """
        Get cached global role permission check result
        
        Args:
            user_id: User ID
            permission: Permission name
            
        Returns:
            Cached permission result or None
        """
        try:
            cache_key = f"{PERMISSION_PREFIX}{user_id}_{permission}"
            cached_data = self.redis.get(cache_key)

            if cached_data:
                permission_data = json.loads(cached_data)
                logger.debug(f"Permission check cache hit: user_{user_id}_{permission}")
                return permission_data.get("has_permission")

            logger.debug(f"Permission check cache miss: user_{user_id}_{permission}")
            return None

        except Exception as e:
            logger.error(f"Failed to get permission check: {e}")
            return None

    # =============================================================================
    # USER TYPE CACHING
    # =============================================================================

    def set_user_type(self, user_id: str, user_type: str, additional_data: Dict[str, Any] = None) -> bool:
        """
        Cache user type information
        
        Args:
            user_id: User ID
            user_type: User type (root, admin, consumer)
            additional_data: Additional user type data
            
        Returns:
            Success status
        """
        try:
            cache_key = self._generate_cache_key(USER_TYPE_PREFIX, user_id)

            type_data = {
                "user_type": user_type,
                "cached_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "user_id": user_id
            }

            if additional_data:
                type_data.update(additional_data)

            result_json = json.dumps(type_data, default=str)
            result = self.redis.setex(cache_key, USER_INFO_TTL, result_json)

            if result:
                logger.debug(f"User type cached: user_{user_id}_{user_type}")

            return bool(result)

        except Exception as e:
            logger.error(f"Failed to cache user type for user_{user_id}: {e}")
            return False

    def get_user_type(self, user_id: str) -> Optional[Dict[str, Any]]:
        """
        Get cached user type information
        
        Args:
            user_id: User ID
            
        Returns:
            Cached user type data or None
        """
        try:
            cache_key = self._generate_cache_key(USER_TYPE_PREFIX, user_id)
            cached_data = self.redis.get(cache_key)

            if cached_data:
                type_data = json.loads(cached_data)
                logger.debug(f"User type cache hit: user_{user_id}")
                return type_data

            logger.debug(f"User type cache miss: user_{user_id}")
            return None

        except Exception as e:
            logger.error(f"Failed to get user type for user_{user_id}: {e}")
            return None

    # =============================================================================
    # CACHE INVALIDATION
    # =============================================================================

    def invalidate_user_cache(self, user_id: str) -> bool:
        """
        Invalidate the derived cache entries for a specific user.

        Drops access/permission/user-type/user-info entries and the user's
        ``session_full:*`` validation cache. The ``session:*`` access-session records
        are authoritative auth state, not cache, and are kept: a profile or password
        change must not sign the user out. Revoke sessions explicitly with
        ``invalidate_user_sessions`` or ``auth_lifecycle.revoke_user_auth_state``.

        Args:
            user_id: User ID

        Returns:
            Success status
        """
        try:
            # Find all keys related to this user
            patterns = [
                f"{ACCESS_PREFIX}{user_id}_*",
                f"{PERMISSION_PREFIX}{user_id}_*",
                f"{USER_TYPE_PREFIX}{user_id}",
                f"{USER_INFO_PREFIX}{user_id}_*"
            ]

            deleted_count = 0
            for pattern in patterns:
                deleted_count += self._delete_pattern(pattern)
            
            # Rebuild validated sessions from fresh data; the sessions themselves stay valid
            deleted_count += self.invalidate_user_full_sessions(user_id)

            logger.info(f"Invalidated {deleted_count} cache entries for user_{user_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to invalidate user cache for user_{user_id}: {e}")
            return False

    def _project_access_keys(self, project_id: str, *, include_legacy_patterns: bool) -> Iterator[Any]:
        separator = ACCESS_PROJECT_SEPARATOR.encode()
        requested_project = str(project_id).encode()
        for key in self._iter_keys(f"{ACCESS_PREFIX}*_{project_id}"):
            raw_key = key.encode() if isinstance(key, str) else key
            _, marker, owner = raw_key.rpartition(separator)
            if marker:
                matches = owner == requested_project
            else:
                # Extra underscores make the user/project boundary ambiguous in older keys.
                matches = raw_key.count(b"_") == 1 or include_legacy_patterns
            if matches:
                yield key

    def invalidate_project_cache(self, project_id: str, *, include_legacy_patterns: bool = False) -> bool:
        """Clear project access checks. Only root maintenance may use the broader legacy patterns."""
        try:
            keys = self._project_access_keys(project_id, include_legacy_patterns=include_legacy_patterns)
            deleted_count = self._delete_keys_in_batches(keys)
            if include_legacy_patterns:
                for prefix in (PERMISSION_PREFIX, ROLE_PREFIX):
                    deleted_count += self._delete_pattern(f"{prefix}*_{project_id}_*")

            logger.info(f"Invalidated {deleted_count} cache entries for project_{project_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to invalidate project cache for project_{project_id}: {e}")
            return False

    def clear_all_cache(self) -> bool:
        """
        Clear entire authentication cache
        
        Returns:
            Success status
        """
        try:
            # Get all authentication-related cache keys
            patterns = [
                f"{SESSION_PREFIX}*",
                f"{ACCESS_PREFIX}*",
                f"{ROLE_PREFIX}*",
                f"{PERMISSION_PREFIX}*",
                f"{USER_INFO_PREFIX}*",
                f"{USER_TYPE_PREFIX}*"
            ]

            deleted_count = 0
            for pattern in patterns:
                deleted_count += self._delete_pattern(pattern)

            logger.warning(f"FULL CACHE CLEAR: Invalidated {deleted_count} cache entries")
            return True

        except Exception as e:
            logger.error(f"Failed to clear all cache: {e}")
            return False

    def invalidate_role_cache(self, user_id: Optional[str] = None) -> bool:
        """
        Invalidate global role-related cache entries
        
        Args:
            user_id: Optional user ID to limit scope
            
        Returns:
            True if invalidated successfully
        """
        try:
            if user_id:
                # Invalidate role cache for specific user
                patterns = [
                    f"{PERMISSION_PREFIX}{user_id}_*",
                    f"{ROLE_PREFIX}{user_id}_*"
                ]
            else:
                # Invalidate all role cache
                patterns = [
                    f"{PERMISSION_PREFIX}*",
                    f"{ROLE_PREFIX}*"
                ]

            deleted_count = 0
            for pattern in patterns:
                deleted_count += self._delete_pattern(pattern)

            scope = f"user_{user_id}" if user_id else "all_users"
            logger.info(f"Invalidated {deleted_count} role cache entries for {scope}")
            return True

        except Exception as e:
            logger.error(f"Failed to invalidate role cache: {e}")
            return False

    # =============================================================================
    # API KEY VALIDATION CACHING
    # =============================================================================

    def set_api_key(self, public_id: str, validation_data: Dict[str, Any]) -> bool:
        """
        Cache API key validation result with short TTL (60s).

        Args:
            public_id: The API key's public identifier
            validation_data: Dict with validated key metadata
                (user_id, project_id, permissions, groups, etc.)

        Returns:
            Success status
        """
        try:
            cache_key = f"{APIKEY_PREFIX}{public_id}"
            data_json = json.dumps(validation_data, default=str)

            result = self.redis.setex(cache_key, APIKEY_TTL, data_json)

            if result:
                logger.debug(f"API key cached: {public_id[:8]}... for {APIKEY_TTL} seconds")

            return bool(result)

        except Exception as e:
            logger.error(f"Failed to cache API key {public_id[:8]}...: {e}")
            return False

    def get_api_key(self, public_id: str) -> Optional[Dict[str, Any]]:
        """
        Get cached API key validation data.

        Args:
            public_id: The API key's public identifier

        Returns:
            Cached validation data or None if not found/expired
        """
        try:
            cache_key = f"{APIKEY_PREFIX}{public_id}"
            cached_data = self.redis.get(cache_key)

            if cached_data:
                validation_data = json.loads(cached_data)
                logger.debug(f"API key cache hit: {public_id[:8]}...")
                return validation_data

            logger.debug(f"API key cache miss: {public_id[:8]}...")
            return None

        except Exception as e:
            logger.error(f"Failed to get API key {public_id[:8]}...: {e}")
            return None

    def invalidate_api_key(self, public_id: str) -> bool:
        """
        Remove API key from cache immediately.

        Called on revocation, reactivation, or any state change that
        invalidates the cached validation result.

        Args:
            public_id: The API key's public identifier

        Returns:
            Success status
        """
        try:
            cache_key = f"{APIKEY_PREFIX}{public_id}"
            result = self.redis.delete(cache_key)

            if result:
                logger.debug(f"API key cache invalidated: {public_id[:8]}...")

            return bool(result)

        except Exception as e:
            logger.error(f"Failed to invalidate API key {public_id[:8]}...: {e}")
            return False

    # =============================================================================
    # CACHE STATISTICS
    # =============================================================================

    def get_cache_stats(self) -> Dict[str, Any]:
        """
        Get cache statistics
        
        Returns:
            Cache statistics dictionary
        """
        try:
            stats = {
                "sessions": self._count_pattern(f"{SESSION_PREFIX}*"),
                "access_checks": self._count_pattern(f"{ACCESS_PREFIX}*"),
                "permission_checks": self._count_pattern(f"{PERMISSION_PREFIX}*"),
                "user_types": self._count_pattern(f"{USER_TYPE_PREFIX}*"),
                "role_checks": self._count_pattern(f"{ROLE_PREFIX}*"),
                "api_keys": self._count_pattern(f"{APIKEY_PREFIX}*"),
                "total_keys": self._count_pattern("*")
            }

            return stats

        except Exception as e:
            logger.error(f"Failed to get cache stats: {e}")
            return {}


# Global cache manager instance
cache_manager = CacheManager()
