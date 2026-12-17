"""
Centralized Database Configuration

This module provides centralized database connection configuration
to eliminate duplication across database modules.
"""

import logging
import os
import time
from typing import Optional

import pymysql
import redis
from dbutils.persistent_db import PersistentDB
from dbutils.steady_db import SteadyDBConnection

from src.Util.auth_perf import log_auth_timing

logger = logging.getLogger(__name__)


def _require_env(*names: str) -> str:
    for name in names:
        value = os.environ.get(name)
        if value is not None and str(value).strip():
            return value
    joined_names = " or ".join(names)
    raise RuntimeError(f"Missing required environment variable: {joined_names}")


def _get_int_env(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None or not str(value).strip():
        return default

    try:
        return int(value)
    except ValueError as exc:
        raise RuntimeError(f"Invalid integer value for environment variable {name}: {value}") from exc


CONNECTION_CONFIG = {
    "host": _require_env("DB_HOST"),
    "port": _get_int_env("DB_PORT", 3306),
    "user": _require_env("DB_USER"),
    "password": _require_env("DB_MYSQL_PASSWORD"),
    "database": _require_env("DB_NAME"),
    "charset": "utf8mb4",
    "autocommit": False,
    "init_command": "SET SESSION time_zone='+00:00'",
}

DB_POOL_MAXUSAGE = _get_int_env("DB_POOL_MAXUSAGE", 1000)  # SQL operations, 0 disables recycling
DB_POOL_PING = _get_int_env("DB_POOL_PING", 1)              # 0=no ping, 1=ping on borrow


def _mysql_error_code(exc: Exception) -> int:
    if isinstance(exc, pymysql.Error) and exc.args and isinstance(exc.args[0], int):
        return exc.args[0]
    return 0


def _failure_label(exc: Exception) -> str:
    name = type(exc).__name__
    code = _mysql_error_code(exc)
    return f"{name}, MySQL {code}" if code else name


def _open_mysql_connection():
    try:
        return pymysql.connect(**CONNECTION_CONFIG)
    except (pymysql.Error, OSError) as exc:
        # The error wrapper and the audit logger both render exception text.
        raise pymysql.OperationalError(_mysql_error_code(exc), "MySQL connection unavailable") from None


class _MySQLConnection(SteadyDBConnection):
    """Only retire a session after its last caller has released it."""

    _depth = 0
    released = False

    def __enter__(self):
        self._depth += 1
        return self

    def __exit__(self, *exc):
        try:
            super().__exit__(*exc)
        finally:
            self._depth -= 1
            self.released = self._depth == 0

    def close(self):
        super().close()
        self.released = self._depth == 0

    def recycle_due(self) -> bool:
        return self.released and not self._transaction and 0 < DB_POOL_MAXUSAGE <= self._usage

    def defer_recycle(self) -> bool:
        # PyMySQL returns None on success. Never reconnect during this check.
        try:
            if self.ping(reconnect=False) is False:
                return False
        except (pymysql.Error, OSError):
            return False
        # Give the live session another interval instead of opening a new
        # connection for every request, error log and audit write.
        self._usage = 0
        return True


class _MySQLPool(PersistentDB):
    def steady_connection(self):
        # DBUtils' built-in maxusage can swap sessions mid-operation and
        # masks a failed reconnect with an empty OperationalError.
        return _MySQLConnection(self._creator, ping=self._ping, closeable=False)

    def connection(self, shareable=False):
        current = getattr(self.thread, "connection", None)
        if current is not None and current.recycle_due():
            try:
                conn = self.steady_connection()
            except pymysql.OperationalError as exc:
                if not current.defer_recycle():
                    current._close()
                    del self.thread.connection
                    raise
                logger.warning("Deferred MySQL connection recycle (%s)", _failure_label(exc))
                conn = current
            else:
                current._close()
                self.thread.connection = conn
        else:
            conn = super().connection(shareable)
        conn.released = False
        return conn


# Module-level pool, lazily initialized on first get_connection() call
_pool: Optional[_MySQLPool] = None

# Redis connection configuration
REDIS_CONFIG = {
    "host": _require_env("REDIS_HOST"),
    "port": _get_int_env("REDIS_PORT", 6379),
    "db": _get_int_env("REDIS_DB", 0),
    "password": os.environ.get("DB_REDIS_PASSWORD")
}


def get_connection():
    """Get MySQL database connection from PersistentDB pool.

    Pool is lazily initialized on first call using DBUtils PersistentDB.
    Interface unchanged — all existing callers work without modification.
    """
    from src.Util.db_transaction import current_connection

    borrowed = current_connection()
    if borrowed is not None:
        return borrowed
    global _pool
    if _pool is None:
        _pool = _MySQLPool(
            creator=_open_mysql_connection,
            ping=DB_POOL_PING,
        )
    t0 = time.monotonic()
    try:
        conn = _pool.connection()
    except Exception as exc:
        logger.error("Failed to acquire MySQL connection (%s)", _failure_label(exc))
        raise
    log_auth_timing(logger, "db_connection", time.monotonic() - t0)
    return conn


def get_redis_client():
    """Get Redis client connection"""
    return redis.StrictRedis(**REDIS_CONFIG)


# Global Redis client instance
redis_client = get_redis_client()
