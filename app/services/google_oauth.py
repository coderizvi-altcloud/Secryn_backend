"""
Google OAuth server-side verification.

The frontend performs the actual Google sign-in redirect and obtains an ID
token (JWT) from Google. It posts that token plus the user profile to our
/auth/login endpoint.

If GOOGLE_CLIENT_ID is configured, the server verifies the token directly
against Google before trusting the user-supplied profile claims. This
prevents a client from fabricating an arbitrary google_id / email to
impersonate any user.

Verification relies on Google's tokeninfo endpoint, which is simple and needs
no key management. For higher throughput a local JWT verification against
Google's JWKS could be used instead.
"""

import logging

from fastapi import HTTPException, status

from app.core.config import settings
from app.utils.http_client import fetch_json
from app.schemas.user import UserCreate

logger = logging.getLogger(__name__)

_GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"


async def verify_google_id_token(id_token: str) -> UserCreate:
    """
    Verify a Google ID token and return validated user claims.

    Hits Google's tokeninfo endpoint and checks:
      - the token is valid and not expired,
      - the aud (audience) matches our configured GOOGLE_CLIENT_ID,
      - the email is verified (email_verified == 'true').

    Args:
        id_token: The Google ID token JWT from the client.

    Returns:
        UserCreate built from the verified Google claims.

    Raises:
        HTTPException(401): If verification fails for any reason.
    """
    if not settings.GOOGLE_CLIENT_ID:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Google OAuth is not configured on the server.",
        )

    try:
        info = await fetch_json(
            service_name="google_tokeninfo",
            method="POST",
            url=_GOOGLE_TOKENINFO_URL,
            json_body={"id_token": id_token},
        )
    except Exception as exc:
        logger.warning("Google token verification failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unable to verify Google credentials.",
        ) from exc

    audience = info.get("aud")
    if audience != settings.GOOGLE_CLIENT_ID:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google token was issued for a different application.",
        )

    if str(info.get("email_verified", "")).lower() != "true":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google email is not verified.",
        )

    email = info.get("email")
    google_id = info.get("sub")
    if not email or not google_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google token is missing required claims.",
        )

    return UserCreate(
        google_id=str(google_id),
        email=str(email),
        email_verified=True,
        name=str(info.get("name") or email),
        picture_url=str(info["picture"]) if info.get("picture") else None,
        given_name=str(info["given_name"]) if info.get("given_name") else None,
        locale=str(info["locale"]) if info.get("locale") else None,
        last_name=str(info["family_name"]) if info.get("family_name") else None,
    )


def is_google_oauth_enabled() -> bool:
    """Whether Google server-side verification is active."""
    return bool(settings.GOOGLE_CLIENT_ID)
