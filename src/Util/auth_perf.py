"""Logging policy for authentication timings."""

import logging

SLOW_AUTH_MS = 100


def log_auth_timing(logger: logging.Logger, operation: str, elapsed_seconds: float) -> None:
    duration_ms = elapsed_seconds * 1000
    level = logging.WARNING if duration_ms >= SLOW_AUTH_MS else logging.DEBUG
    logger.log(level, "AUTH_PERF|%s|%.3f", operation, duration_ms, stacklevel=2)
