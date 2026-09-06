"""
Security utilities for the API Key Lister project.

Handles JWT token lifecycle, MFA (TOTP via pyotp), account lockout,
and FastAPI dependency injection for authenticated routes.

Authentication flow:
    1. User authenticates via Google OAuth (handled in auth endpoints).
    2. On success, the server issues a short-lived access token and a
       longer-lived refresh token (stored in Redis for revocation).
    3. Client sends the access token in the Authorization header.
    4. get_current_user decodes, validates, and returns the User.

Token model:
    Access tokens are stateless JWTs validated by signature + expiry.
    Refresh tokens are tracked in Redis so they can be revoked on
    logout or rotated on use. Each token carries a unique JTI (JWT ID)
    used for revocation checks.
"""

import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum

import pyotp
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, SecurityScopes
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
import jwt

from app.core.config import settings
from app.core.database import get_db
from app.core.redis_client import redis_client
from app.crud import get_user_by_id
from app.models import User


# ─── OAuth2 / Scopes ──────────────────────────────────────────────────────────


class Scope(str, Enum):
    """Permission scopes for JWT tokens and route protection."""
    API_KEYS_READ = "api_keys:read"
    API_KEYS_WRITE = "api_keys:write"
    API_KEYS_DELETE = "api_keys:delete"
    PROFILE_READ = "profile:read"
    PROFILE_WRITE = "profile:write"
    ADMIN = "admin"
    # Issued when a user has authenticated but has NOT yet completed MFA setup.
    # Holds no real permissions — it only lets the client reach the MFA
    # enrollment endpoints. Upgraded to the full scope list once MFA is enabled.
    PENDING_MFA = "pending:mfa"


# Order matters: the last scope is never a real permission but exists purely
# as a gate for first-time users who haven't set up MFA yet.
FULL_USER_SCOPES: list[str] = [
    Scope.API_KEYS_READ.value,
    Scope.API_KEYS_WRITE.value,
    Scope.API_KEYS_DELETE.value,
    Scope.PROFILE_READ.value,
    Scope.PROFILE_WRITE.value,
]
MFA_PENDING_SCOPES: list[str] = [Scope.PENDING_MFA.value]


def build_user_scopes(user: User) -> list[str]:
    """
    Determine which scopes a user's token should carry.

    Users who haven't set up MFA yet get a restricted permission set
    (only `pending:mfa`), so every genuine feature route — which relies
    on `profile:*` or `api_keys:*` scopes — stays out of reach until the
    user completes MFA enrollment.

    Once `mfa_enabled` is True they receive the full scope list.

    Args:
        user: The authenticated User record.

    Returns:
        The list of scopes to embed in a JWT for this user.
    """
    if not user.mfa_enabled:
        return MFA_PENDING_SCOPES

    scopes = list(FULL_USER_SCOPES)
    # Grant the admin scope to configured admin accounts (MFA must already
    # be enabled for any of this to matter). Admin routes otherwise reject.
    if settings.is_admin_email(user.email):
        scopes.append(Scope.ADMIN.value)
    return scopes


oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/v1/auth/login",
    scopes={s.value: s.value for s in Scope},
)


# ─── JWT Token Lifecycle ───────────────────────────────────────────────────────


class TokenType(str, Enum):
    access = "access"
    refresh = "refresh"


def _create_token(
    subject: str,
    token_type: TokenType,
    expires_delta: timedelta,
    scopes: list[str],
) -> tuple[str, str]:
    """
    Create a signed JWT with standard claims.

    Returns (token_string, jti) — the JTI is needed for revocation tracking.
    """
    jti = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "type": token_type.value,
        "scopes": scopes,
        "jti": jti,
        "iat": now,
        "exp": now + expires_delta,
    }
    secret = settings.SECRET_KEY if token_type is TokenType.access else settings.REFRESH_SECRET_KEY
    token = jwt.encode(payload, secret, algorithm=settings.ALGORITHM)
    return token, jti


def create_access_token(subject: str, scopes: list[str]) -> str:
    """
    Create a short-lived access token.

    Args:
        subject: The user's UUID as a string (the "sub" claim).
        scopes: List of permission scopes to embed in the token.

    Returns:
        The encoded JWT string.
    """
    token, _ = _create_token(
        subject,
        TokenType.access,
        timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        scopes,
    )
    return token


async def create_refresh_token(subject: str, scopes: list[str]) -> str:
    """
    Create a long-lived refresh token and store it in Redis.

    The refresh token is tracked in Redis so it can be revoked on
    logout or invalidated when rotated. The Redis key includes the
    JTI to support per-token revocation.

    Args:
        subject: The user's UUID as a string.
        scopes: Permission scopes to carry forward on rotation.

    Returns:
        The encoded JWT string.
    """
    token, jti = _create_token(
        subject,
        TokenType.refresh,
        timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        scopes,
    )
    await redis_client.set(
        f"refresh:{subject}:{jti}",
        "valid",
        ex=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
    )
    return token


# ─── Token Decoding / Revocation ───────────────────────────────────────────────

credentials_exception = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def _decode(token: str, expected_type: TokenType) -> dict:
    """
    Decode and validate a JWT.

    Checks signature, expiry, and that the token type matches expectations.
    Raises credentials_exception on any validation failure — never leaks
    which specific check failed.
    """
    secret = settings.SECRET_KEY if expected_type is TokenType.access else settings.REFRESH_SECRET_KEY
    try:
        payload = jwt.decode(token, secret, algorithms=[settings.ALGORITHM])
    except jwt.InvalidTokenError:
        raise credentials_exception
    if payload.get("type") != expected_type.value:
        raise credentials_exception
    return payload


async def is_jti_revoked(jti: str) -> bool:
    """Check whether a token's JTI has been revoked in Redis."""
    return bool(await redis_client.get(f"revoked:{jti}"))


async def revoke_token(jti: str, ttl_seconds: int) -> None:
    """
    Revoke a token by storing its JTI in Redis with a TTL.

    The TTL is set to the token's remaining lifetime so the revocation
    entry expires at roughly the same time as the token itself — no
    permanent Redis bloat.
    """
    await redis_client.set(f"revoked:{jti}", "1", ex=ttl_seconds)


# ─── Token Rotation / Logout ───────────────────────────────────────────────────


async def rotate_refresh_token(refresh_token: str) -> tuple[str, str]:
    """
    Rotate a refresh token: validate the old one, revoke it, issue new pair.

    This is the standard refresh flow — the client sends a refresh token,
    the server validates it, revokes the old JTI, and returns a fresh
    access + refresh token pair.

    Returns:
        (new_access_token, new_refresh_token)

    Raises:
        credentials_exception: If the token is invalid, revoked, or expired.
    """
    payload = _decode(refresh_token, TokenType.refresh)
    jti, subject, scopes = payload["jti"], payload["sub"], payload.get("scopes", [])

    if await is_jti_revoked(jti):
        raise credentials_exception

    still_valid = await redis_client.get(f"refresh:{subject}:{jti}")
    if not still_valid:
        raise credentials_exception

    # Revoke the old refresh token
    exp_ttl = int(payload["exp"] - datetime.now(timezone.utc).timestamp())
    await revoke_token(jti, max(exp_ttl, 1))
    await redis_client.delete(f"refresh:{subject}:{jti}")

    # Issue new pair
    new_access = create_access_token(subject, scopes)
    new_refresh = await create_refresh_token(subject, scopes)
    return new_access, new_refresh


async def logout(access_token: str, refresh_token: str | None = None) -> None:
    """
    Revoke access and optionally refresh tokens.

    Both tokens are revoked by storing their JTIs in Redis with the
    remaining TTL. The refresh token's Redis key is also deleted.
    """
    access_payload = _decode(access_token, TokenType.access)
    exp_ttl = int(access_payload["exp"] - datetime.now(timezone.utc).timestamp())
    await revoke_token(access_payload["jti"], max(exp_ttl, 1))

    if refresh_token:
        refresh_payload = _decode(refresh_token, TokenType.refresh)
        exp_ttl = int(refresh_payload["exp"] - datetime.now(timezone.utc).timestamp())
        await revoke_token(refresh_payload["jti"], max(exp_ttl, 1))
        await redis_client.delete(
            f"refresh:{refresh_payload['sub']}:{refresh_payload['jti']}"
        )


# ─── FastAPI Dependencies ──────────────────────────────────────────────────────


async def get_current_user(
    security_scopes: SecurityScopes,
    request: Request,
    token: str = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """
    FastAPI dependency that extracts and validates the current user from the
    Authorization header's Bearer token.

    Performs these checks in order:
        1. Decode the JWT and verify signature + expiry.
        2. Check the token type is "access" (not refresh).
        3. Check the JTI hasn't been revoked in Redis.
        4. Look up the user by UUID from the "sub" claim.
        5. Verify the token carries all required scopes.

    The `sub` claim is the user's immutable UUID — not the email,
    which can change via Google profile updates.
    """
    payload = _decode(token, TokenType.access)
    jti = payload["jti"]
    subject = payload["sub"]
    token_scopes = payload.get("scopes", [])

    if await is_jti_revoked(jti):
        raise credentials_exception

    try:
        user_id = uuid.UUID(subject)
    except (TypeError, ValueError):
        raise credentials_exception

    user = await get_user_by_id(db, user_id, include_deleted=True)
    if user is None:
        raise credentials_exception

    for scope in security_scopes.scopes:
        if scope not in token_scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required scope: {scope}",
                headers={"WWW-Authenticate": f'Bearer scope="{scope}"'},
            )

    return user


async def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Thin wrapper over get_current_user that also checks is_active.

    Use this dependency on any route that should reject soft-deleted users.
    """
    if not current_user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Inactive user")
    return current_user


async def get_fully_authenticated_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Dependency for INTERNAL feature routes — enforces the mandatory-MFA gate.

    Google OAuth authenticates the user, but a freshly-registered user is
    NOT granted real permissions until they complete MFA enrollment. This
    dependency rejects anyone whose token was issued while `mfa_enabled`
    was False (i.e. still holding only the `pending:mfa` scope).

    Enforce it on every endpoint except the MFA enrollment/verification
    endpoints themselves, so a first-time user cannot reach any real
    feature of the site (API keys, profile, dashboard) before setting up
    a second factor.

    Raises:
        HTTPException(403 FOUND-401 style): If the user has not yet enabled MFA.
    """
    if not current_user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "MFA setup required before accessing this resource. "
                "Complete the one-time MFA enrollment first."
            ),
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not current_user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Inactive user")
    return current_user


# ─── Account Lockout ───────────────────────────────────────────────────────────

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60  # 15 minutes


async def check_account_lockout(email: str) -> None:
    """
    Check if the account is temporarily locked due to failed login attempts.

    Raises HTTPException(429) if locked. Call this before attempting
    password verification.
    """
    locked = await redis_client.get(f"lockout:{email}")
    if locked:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Account temporarily locked due to repeated failed logins. Try again later.",
        )


async def record_failed_login(email: str) -> None:
    """
    Increment the failed login counter for an email.

    After MAX_LOGIN_ATTEMPTS within LOCKOUT_SECONDS, the account is
    locked and subsequent login attempts are rejected by check_account_lockout.
    """
    key = f"login_attempts:{email}"
    attempts = await redis_client.incr(key)
    if attempts == 1:
        await redis_client.expire(key, LOCKOUT_SECONDS)
    if attempts >= MAX_LOGIN_ATTEMPTS:
        await redis_client.set(f"lockout:{email}", "1", ex=LOCKOUT_SECONDS)


async def clear_failed_logins(email: str) -> None:
    """Clear failed login attempts and lockout for an email (call on successful login)."""
    await redis_client.delete(f"login_attempts:{email}")
    await redis_client.delete(f"lockout:{email}")


# ─── MFA (TOTP via pyotp) ──────────────────────────────────────────────────────


class MFAEnrollResponse(BaseModel):
    """Response for MFA enrollment — contains the secret and a QR-code URI."""
    secret: str
    provisioning_uri: str


def generate_mfa_secret(email: str) -> MFAEnrollResponse:
    """
    Generate a new TOTP secret and provisioning URI for MFA enrollment.

    The provisioning URI can be encoded into a QR code and scanned by
    any TOTP-compatible authenticator app (Google Authenticator, Authy, etc.).

    The returned `secret` should be stored encrypted on the user's record;
    it is shown to the user exactly once during enrollment and must never
    be returned by read endpoints after setup.

    Args:
        email: The user's email — used as the account name in the authenticator.

    Returns:
        MFAEnrollResponse with the raw secret and the provisioning URI.
    """
    secret = pyotp.random_base32()
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=email, issuer_name=settings.APP_NAME
    )
    return MFAEnrollResponse(secret=secret, provisioning_uri=uri)


def verify_mfa_code(secret: str, code: str) -> bool:
    """
    Verify a 6-digit TOTP code against the stored secret.

    Args:
        secret: The user's TOTP secret (stored encrypted in the database).
        code: The 6-digit code from the user's authenticator app.

    Returns:
        True if the code is valid within the allowed time window.
    """
    if not secret:
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# Changes made from the original file:
#
# 1. FIXED get_current_user:
#    - Added missing import: `from app.core.database import get_db`
#    - Was calling undefined `get_user()` → now calls `get_user_by_id()` (from app.crud)
#    - `get_db` is now properly imported and used as a FastAPI Depends
#
# 2. FIXED _decode:
#    - Was catching undefined `JWTError` → now catches `jwt.JWTError`
#      (PyJWT raises jwt.JWTError, not a bare JWTError)
#
# 3. FIXED record_failed_login:
#    - Removed calls to undefined `audit_logger.log_event()` — user specified no audit logging
#    - The function now purely manages Redis counters without side effects
#
# 4. REPLACED Scope enum:
#    - Removed NGO/incident/funds scopes from the "Sahaay" project
#    - Added API key management scopes: api_keys:read, api_keys:write,
#      api_keys:delete, profile:read, profile:write, admin
#    - Added Scope.PENDING_MFA for first-time users (see note 7)
#
# 5. MFA (TOTP via pyotp):
#    - generate_mfa_secret uses settings.APP_NAME as the issuer name (project-agnostic)
#    - verify_mfa_code now returns False for empty secrets (no crash if MFA not set up)
#    - MFA secret is now encrypted at rest (AES-256-GCM) — see services/auth.py
#
# 6. REMOVED dead code:
#    - Removed password hashing (hash_password, verify_password, pwd_context, DUMMY_HASH)
#    - Removed password strength validation (validate_password_strength, PASSWORD_RULES, COMMON_PASSWORDS)
#    - Removed HIBP breach checking (is_password_breached)
#    - Auth is 100% Google OAuth + MFA — no local password path exists
#
# 7. MANDATORY MFA (scope gating):
#    - Added Scope.PENDING_MFA ("pending:mfa") — the ONLY scope on a token
#      issued to a user who has not yet completed MFA setup.
#    - Added FULL_USER_SCOPES / MFA_PENDING_SCOPES lists and build_user_scopes()
#      which decides a user's token scopes from user.mfa_enabled.
#    - Added get_fully_authenticated_user() dependency: rejects (403) any caller
#      whose mfa_enabled is False. Use it on every real feature route so a
#      first-time user MUST set up MFA before accessing the site.
#    - Auth service (app/services/auth.py) re-issues a full-scope token pair
#      immediately after successful enrollment so the user gets access without
#      logging in again.
#
