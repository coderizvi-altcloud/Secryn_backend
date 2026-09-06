import pytest
from unittest.mock import patch

from app.core.security import (
    build_user_scopes,
    FULL_USER_SCOPES,
    MFA_PENDING_SCOPES,
    Scope,
)
from app.services.google_oauth import (
    verify_google_id_token,
    is_google_oauth_enabled,
)
from app.core.config import settings
from tests.conftest import make_user


# ─── build_user_scopes / admin ────────────────────────────────────────────────


class TestBuildUserScopes:
    async def test_mfa_pending_restricts_scopes(self):
        user = make_user(mfa_enabled=False)
        scopes = build_user_scopes(user)
        assert scopes == MFA_PENDING_SCOPES
        assert Scope.ADMIN.value not in scopes

    async def test_full_user_gets_all_user_scopes(self):
        user = make_user(mfa_enabled=True)
        scopes = build_user_scopes(user)
        assert set(scopes) == set(FULL_USER_SCOPES)
        assert Scope.ADMIN.value not in scopes

    async def test_admin_email_gets_admin_scope(self):
        with patch.object(settings, "ADMIN_EMAILS", "admin@example.com, Other@Example.com"):
            scopes = build_user_scopes(make_user(email="admin@example.com", mfa_enabled=True))
            assert Scope.ADMIN.value in scopes

    async def test_non_admin_email_does_not_get_admin_scope(self):
        with patch.object(settings, "ADMIN_EMAILS", "admin@example.com"):
            scopes = build_user_scopes(make_user(email="user@example.com", mfa_enabled=True))
            assert Scope.ADMIN.value not in scopes

    async def test_admin_email_but_mfa_pending_no_admin(self):
        with patch.object(settings, "ADMIN_EMAILS", "admin@example.com"):
            scopes = build_user_scopes(make_user(email="admin@example.com", mfa_enabled=False))
            assert Scope.ADMIN.value not in scopes


# ─── Google OAuth verification ────────────────────────────────────────────────


class TestGoogleOAuth:
    async def test_not_configured_raises_503(self):
        with patch.object(settings, "GOOGLE_CLIENT_ID", ""):
            assert is_google_oauth_enabled() is False
            with pytest.raises(Exception):
                await verify_google_id_token("any-token")

    async def test_verifies_and_builds_user(self):
        with patch.object(settings, "GOOGLE_CLIENT_ID", "client-123"):
            with patch(
                "app.services.google_oauth.fetch_json",
                return_value={
                    "aud": "client-123",
                    "sub": "111222333",
                    "email": "user@example.com",
                    "email_verified": "true",
                    "name": "Jane Doe",
                    "given_name": "Jane",
                    "family_name": "Doe",
                    "picture": "https://example.com/pic.png",
                    "locale": "en",
                },
            ):
                user = await verify_google_id_token("valid-token")
                assert user.google_id == "111222333"
                assert user.email == "user@example.com"
                assert user.email_verified is True
                assert user.name == "Jane Doe"

    async def test_wrong_audience_rejected(self):
        with patch.object(settings, "GOOGLE_CLIENT_ID", "expected-client"):
            with patch(
                "app.services.google_oauth.fetch_json",
                return_value={"aud": "other-client", "sub": "1", "email": "x@y.com", "email_verified": "true"},
            ):
                with pytest.raises(Exception):
                    await verify_google_id_token("token")

    async def test_unverified_email_rejected(self):
        with patch.object(settings, "GOOGLE_CLIENT_ID", "client-123"):
            with patch(
                "app.services.google_oauth.fetch_json",
                return_value={"aud": "client-123", "sub": "1", "email": "x@y.com", "email_verified": "false"},
            ):
                with pytest.raises(Exception):
                    await verify_google_id_token("token")
