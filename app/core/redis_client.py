import redis.asyncio as redis

from .config import settings


def _normalize_redis_url(url: str) -> str:
    """
    Ensure a Redis URL carries a scheme the redis client can parse.

    Some hosting platforms inject REDIS_URL as a bare `host:port` string with
    no scheme, which makes redis.from_url() raise a ValueError at import time
    and kill the whole app. If the scheme is missing or unknown, default to
    redis://. `rediss://` (TLS) is preserved.
    """
    stripped = (url or "").strip()
    if not stripped:
        return ""
    lowered = stripped.lower()
    for scheme in ("rediss://", "redis://", "unix://"):
        if lowered.startswith(scheme):
            return stripped
    return f"redis://{stripped}"


def _build_client(url: str) -> redis.Redis:
    normalized = _normalize_redis_url(url or settings.REDIS_URL)
    if not normalized:
        # No configured Redis — return a client that fails lazily on use
        # rather than crashing during import (degraded, documented).
        normalized = "redis://127.0.0.1:6379"
    return redis.from_url(normalized, decode_responses=True, encoding="utf-8")


redis_client: redis.Redis = _build_client(settings.REDIS_URL)


async def get_redis() -> redis.Redis:
    return redis_client
