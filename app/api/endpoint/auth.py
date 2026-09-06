from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
import jwt

from app.core.config import settings
from app.core.database import get_db
from app.core.rate_limit import limiter, AUTH_LOGIN_LIMIT, MFA_VERIFY_LIMIT
from app.core.security import (
    get_current_active_user,
    rotate_refresh_token,
    logout as revoke_tokens,
    oauth2_scheme,
    Scope,
)
from app.schemas.user import (
    UserCreate,
    TokenPair,
    MFAEnrollStartResponse,
    MFAEnrollConfirm,
    MFAVerify,
)
from app.services.auth import (
    issue_token_pair,
    start_mfa_enrollment,
    confirm_mfa_enrollment,
    perform_login_mfa,
)
from app.services.google_oauth import (
    is_google_oauth_enabled,
    verify_google_id_token,
)
from app.crud.user import create_user, get_user_by_google_id
from app.models.user import User

router = APIRouter(prefix="/auth", tags=["Auth"])


class GoogleLoginRequest(BaseModel):
    """
    Payload for /auth/login.

    When GOOGLE_CLIENT_ID is configured, `id_token` is required and verified
    against Google; the optional profile fields are ignored. In development
    (no GOOGLE_CLIENT_ID) the profile fields are used directly.
    """
    id_token: str | None = Field(default=None)
    profile: UserCreate | None = Field(default=None)


# ─── Google OAuth Login ────────────────────────────────────────────────────────


@router.post(
    "/login",
    response_model=TokenPair,
    status_code=status.HTTP_200_OK,
    summary="Google OAuth login / registration",
)
@limiter.limit(AUTH_LOGIN_LIMIT)
async def login(
    request: Request,
    body: GoogleLoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Authenticate via Google OAuth.

    Two modes:
      - Production (GOOGLE_CLIENT_ID set): the client sends a Google ID token
        in `id_token`; the server verifies it against Google before trusting
        any claims. The `profile` field is ignored.
      - Development (no GOOGLE_CLIENT_ID): the client sends the user profile
        directly in `profile`; claims are trusted as-is (for local testing).

    Creates the account if it doesn't exist, then returns a token pair.
    Tokens carry restricted scopes until MFA enrollment is complete.
    """
    if is_google_oauth_enabled():
        data = await verify_google_id_token(body.id_token or "")
    else:
        data = body.profile
        if data is None:
            from fastapi import HTTPException
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing profile in development login.",
            )

    existing = await get_user_by_google_id(db, data.google_id)
    if existing is None:
        existing = await create_user(db, data)

    return await issue_token_pair(existing)


# ─── MFA Enrollment ───────────────────────────────────────────────────────────


@router.post(
    "/mfa/enroll/start",
    response_model=MFAEnrollStartResponse,
    status_code=status.HTTP_200_OK,
    summary="Start mandatory MFA enrollment",
)
async def mfa_enroll_start(
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Generates a TOTP secret and provisioning URI for the user to scan
    in their authenticator app. The secret is NOT persisted yet — it is
    only staged until the confirm step verifies a real code.
    """
    return await start_mfa_enrollment(db, current_user)


@router.post(
    "/mfa/enroll/confirm",
    response_model=TokenPair,
    status_code=status.HTTP_200_OK,
    summary="Confirm MFA enrollment with TOTP code",
)
async def mfa_enroll_confirm(
    body: MFAEnrollConfirm,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Verifies the 6-digit TOTP code against the staged secret. On success,
    encrypts and persists the secret, flips mfa_enabled to True, and returns
    a fresh token pair with full scopes.
    """
    result = await confirm_mfa_enrollment(
        db, current_user, body.secret, body.code
    )
    return TokenPair(
        access_token=result["access_token"],
        refresh_token=result["refresh_token"],
        token_type=result["token_type"],
        mfa_pending=result["mfa_pending"],
    )


# ─── MFA Verify (Login Second Factor) ─────────────────────────────────────────


@router.post(
    "/mfa/verify",
    response_model=TokenPair,
    status_code=status.HTTP_200_OK,
    summary="Verify MFA second factor during login",
)
@limiter.limit(MFA_VERIFY_LIMIT)
async def mfa_verify(
    request: Request,
    body: MFAVerify,
    db: AsyncSession = Depends(get_db),
):
    """
    Called after the initial login when the user has MFA enabled.
    Verifies the TOTP code and returns a fully-scoped token pair.
    """
    result = await perform_login_mfa(db, body.email, body.code)
    return TokenPair(**result)


# ─── Token Refresh ─────────────────────────────────────────────────────────────


class RefreshRequest(BaseModel):
    """Body payload carrying the refresh token (kept out of URLs/logs)."""
    refresh_token: str = Field(min_length=1)


@router.post(
    "/refresh",
    response_model=TokenPair,
    status_code=status.HTTP_200_OK,
    summary="Rotate refresh token",
)
async def refresh_token(
    body: RefreshRequest,
):
    """
    Validates the refresh token, revokes it, and returns a fresh
    access + refresh token pair.
    """
    new_access, new_refresh = await rotate_refresh_token(body.refresh_token)
    payload = jwt.decode(
        body.refresh_token,
        settings.REFRESH_SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )
    scopes = payload.get("scopes", [])
    return TokenPair(
        access_token=new_access,
        refresh_token=new_refresh,
        mfa_pending=Scope.PENDING_MFA.value in scopes,
    )


# ─── Logout ───────────────────────────────────────────────────────────────────


class LogoutRequest(BaseModel):
    """Body payload carrying an optional refresh token to revoke on logout."""
    refresh_token: str | None = Field(default=None)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Logout — revoke tokens",
)
async def logout(
    body: LogoutRequest,
    token: str = Depends(oauth2_scheme),
):
    """
    Revokes the current access token and optionally the refresh token.
    Both JTIs are stored in Redis with their remaining TTL.
    """
    await revoke_tokens(token, body.refresh_token)
