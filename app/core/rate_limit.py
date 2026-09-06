from slowapi import Limiter
from slowapi.util import get_remote_address

from .config import settings


def _normalize_redis_url(url: str) -> str:
    """Ensure a Redis URL carries a scheme the limits library can parse."""
    stripped = (url or "").strip()
    lowered = stripped.lower()
    for scheme in ("rediss://", "redis://", "unix://"):
        if lowered.startswith(scheme):
            return stripped
    if not stripped:
        return ""
    return f"redis://{stripped}"


def _storage_uri() -> str:
    uri = _normalize_redis_url(settings.RATE_LIMIT_STORAGE_URI)
    return uri or "memory://"


limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200/minute"],
    storage_uri=_storage_uri(),
)

AUTH_LOGIN_LIMIT = "5/minute"
AUTH_SIGNUP_LIMIT = "3/minute"
AUTH_PASSWORD_RESET_LIMIT = "3/minute"
MFA_VERIFY_LIMIT = "5/minute"
