"""
Authentication service — orchestrates the MFA lifecycle.

MFA is MANDATORY in this project. A user who authenticates via Google OAuth
but has never set up MFA is placed in a "pending MFA" state:

    - Their access token carries ONLY the `pending:mfa` scope, which grants
      no real permissions.
    - Every genuine feature route is protected by `get_fully_authenticated_user`,
      which returns 403 until MFA enrollment is complete.
    - The only thing a pending user can do is hit the MFA enrollment endpoints.

Flow for a brand-new user:
    1. Google OAuth registers/login → server returns tokens + a flag
       `mfa_pending: true` (because mfa_enabled is False).
    2. Client sees mfa_pending and forces the user through the
       "Set up authenticator" wizard.
    3. Client calls start_mfa_enrollment → gets a secret + QR URI.
    4. User scans the QR in their authenticator app, types the 6-digit code.
    5. Client calls confirm_mfa_enrollment with that code → if valid, the
       secret is encrypted and persisted, mfa_enabled is set to True.
    6. Server re-issues a fresh token pair carrying the FULL scope list,
       and the user can now use the site normally.

Security:
    The TOTP secret is encrypted at rest using AES-256-GCM with a
    server-managed key (derived from SECRET_KEY). The server decrypts
    it autonomously when verifying TOTP codes — the user never provides
    a passphrase for MFA.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    MFA_PENDING_SCOPES,
    FULL_USER_SCOPES,
    build_user_scopes,
    create_access_token,
    create_refresh_token,
    generate_mfa_secret,
    verify_mfa_code,
)
from app.crud.user import get_user_by_email, update_user
from app.models.user import User
from app.services.encryption import encrypt_server_side, decrypt_server_side


class MFAEnrollmentNeeded(HTTPException):
    """Returned by the verify-second-factor step to signal MFA is not yet set up."""

    def __init__(self) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "MFA is mandatory. You must complete MFA setup before "
                "using this account."
            ),
        )


# ─── Token issuance helpers ────────────────────────────────────────────────────


async def issue_token_pair(user: User) -> dict:
    """
    Issue an access + refresh token pair for a user.

    The scopes embedded depend on the user's MFA state (see build_user_scopes):
        - mfa_enabled == False → only ['pending:mfa'] (site is locked).
        - mfa_enabled == True  → full feature scopes.

    Returns a dict with access_token, refresh_token, token_type, and a
    convenience flag telling the client whether MFA setup is still required.
    """
    subject = str(user.id)
    scopes = build_user_scopes(user)

    access = create_access_token(subject, scopes)
    refresh = await create_refresh_token(subject, scopes)

    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "mfa_pending": not user.mfa_enabled,
    }


async def complete_mfa_upgrade(user: User) -> dict:
    """
    After MFA enrollment succeeds, re-issue tokens with full scopes.

    The old token (pending:mfa only) is not blindly trusted anymore — a fresh
    pair is minted now that mfa_enabled is True, so the client can immediately
    start using protected endpoints without re-logging in.
    """
    return await issue_token_pair(user)


# ─── MFA Enrollment lifecycle ──────────────────────────────────────────────────


async def start_mfa_enrollment(
    db: AsyncSession,
    user: User,
) -> dict:
    """
    Begin the one-time mandatory MFA setup.

    Generates a fresh TOTP secret and returns it along with the provisioning
    URI (for QR rendering). The secret is only staged here — it is NOT yet
    persisted to the user's record; it is written only after the confirm step
    verifies a real code from the user's phone.

    Args:
        db: Async database session (used for any persistence in confirm).
        user: The authenticated (pending-MFA) user.

    Returns:
        dict with temporary secret + provisioning_uri for the frontend to render.
    """
    response = generate_mfa_secret(user.email)
    return {
        "secret": response.secret,
        "provisioning_uri": response.provisioning_uri,
    }


async def confirm_mfa_enrollment(
    db: AsyncSession,
    user: User,
    staged_secret: str,
    code: str,
) -> dict:
    """
    Complete the mandatory MFA enrollment.

    Verifies the code typed by the user against the staged secret. If valid,
    the secret is encrypted with AES-256-GCM (server-managed key) and persisted
    on the user record, and mfa_enabled is flipped to True. A fresh token pair
    with full scopes is returned.

    Args:
        db: Async database session.
        user: The user completing setup.
        staged_secret: The secret returned by start_mfa_enrollment.
        code: The 6-digit TOTP code from the user's authenticator app.

    Returns:
        A fresh token pair (with FULL scopes) plus the updated user info.

    Raises:
        HTTPException(400): If the code does not match the secret.
    """
    if not verify_mfa_code(staged_secret, code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid MFA code. Check the code in your authenticator app and try again.",
        )

    # Encrypt the TOTP secret at rest using AES-256-GCM with a server-managed key.
    ciphertext, nonce, auth_tag = await encrypt_server_side(staged_secret)

    user.encrypted_mfa_secret = ciphertext
    user.mfa_secret_nonce = nonce
    user.mfa_secret_auth_tag = auth_tag
    user.mfa_enabled = True
    await db.commit()
    await db.refresh(user)

    tokens = await issue_token_pair(user)
    tokens["user"] = user
    return tokens


# ─── Second-factor verification during logins ──────────────────────────────────


async def perform_login_mfa(
    db: AsyncSession,
    email: str,
    code: str,
) -> dict:
    """
    Verify the MFA second factor for a returning user during login.

    Decrypts the stored TOTP secret server-side before verification.
    Because MFA is mandatory, users who haven't enrolled yet can never
    reach a "normal" login — but this handles that edge defensively by
    raising MFAEnrollmentNeeded.

    Args:
        db: Async database session.
        email: The user's email (from their Google profile).
        code: The 6-digit TOTP code.

    Returns:
        A fresh token pair (full scopes).

    Raises:
        MFAEnrollmentNeeded: If the user has not completed MFA setup.
        HTTPException(401): If the code is invalid.
    """
    user = await get_user_by_email(db, email)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed.",
        )

    if not user.mfa_enabled:
        raise MFAEnrollmentNeeded()

    # Decrypt the TOTP secret server-side before verification.
    if not user.encrypted_mfa_secret or not user.mfa_secret_nonce or not user.mfa_secret_auth_tag:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MFA secret is missing or corrupted. Please re-enroll.",
        )

    try:
        decrypted_secret = await decrypt_server_side(
            user.encrypted_mfa_secret,
            user.mfa_secret_nonce,
            user.mfa_secret_auth_tag,
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MFA secret decryption failed. Please re-enroll.",
        )

    if not verify_mfa_code(decrypted_secret, code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code.",
        )

    return await issue_token_pair(user)


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# Mandatory-MFA design decisions:
#
# 1. Scope gating (not a boolean flag): a pending user's token carries only
#    `pending:mfa`. Feature routes require `*` scopes and use
#    get_fully_authenticated_user, which rejects pending users. This ties the
#    gate directly into the token, so a revoked/stale token can't bypass it.
#
# 2. start_mfa_enrollment does NOT persist anything. The secret is staged and
#    only written on confirm (after a real code is verified). This prevents a
#    half-configured MFA state if the user closes the wizard mid-way.
#
# 3. On confirm, a fresh token pair is returned immediately, so the user gets
#    full access right away without a second login round-trip.
#
# 4. mfa_secret is encrypted at rest using AES-256-GCM with a server-managed
#    key (derived from SECRET_KEY). This prevents a leaked DB backup from
#    exposing TOTP secrets that could be used to generate valid 6-digit codes.
#