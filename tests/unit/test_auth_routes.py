import uuid
from unittest.mock import AsyncMock, patch

import pytest

from app.core.security import Scope, build_user_scopes
from tests.conftest import make_user


@pytest.fixture(autouse=True)
def _patch_dependencies():
    with patch(
        "app.api.endpoint.auth.is_google_oauth_enabled",
        return_value=False,
    ), patch(
        "app.api.endpoint.auth.get_user_by_google_id",
        new=AsyncMock(return_value=None),
    ), patch(
        "app.api.endpoint.auth.create_user",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.auth.issue_token_pair",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.auth.start_mfa_enrollment",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.auth.confirm_mfa_enrollment",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.auth.perform_login_mfa",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.auth.rotate_refresh_token",
        new=AsyncMock(return_value=("new-access", "new-refresh")),
    ), patch(
        "app.api.endpoint.auth.revoke_tokens",
        new=AsyncMock(),
    ):
        yield


async def _get_mock(name: str) -> AsyncMock:
    import app.api.endpoint.auth as mod
    return getattr(mod, name)


def _token_pair(mfa_pending: bool = False) -> dict:
    return {
        "access_token": "access-token",
        "refresh_token": "refresh-token",
        "token_type": "bearer",
        "mfa_pending": mfa_pending,
    }


# ─── Google OAuth Login ───────────────────────────────────────────────────────


class TestLogin:
    async def test_login_existing_user(self, client, test_user):
        get_by_google = await _get_mock("get_user_by_google_id")
        get_by_google.return_value = test_user
        issue = await _get_mock("issue_token_pair")
        issue.return_value = _token_pair()

        payload = {
            "profile": {
                "google_id": "110248495921234567890",
                "email": "test@example.com",
                "email_verified": True,
                "name": "Test User",
            }
        }
        resp = await client.post("/api/v1/auth/login", json=payload)

        assert resp.status_code == 200
        assert resp.json()["access_token"] == "access-token"
        assert resp.json()["mfa_pending"] is False
        # Should NOT create a new user
        create = await _get_mock("create_user")
        create.assert_not_awaited()

    async def test_login_creates_new_user(self, client, test_user):
        get_by_google = await _get_mock("get_user_by_google_id")
        get_by_google.return_value = None
        create = await _get_mock("create_user")
        create.return_value = test_user
        issue = await _get_mock("issue_token_pair")
        issue.return_value = _token_pair(mfa_pending=True)

        payload = {
            "profile": {
                "google_id": "110248495921234567890",
                "email": "new@example.com",
                "name": "New User",
            }
        }
        resp = await client.post("/api/v1/auth/login", json=payload)

        assert resp.status_code == 200
        create.assert_awaited_once()
        assert resp.json()["mfa_pending"] is True

    async def test_rejects_missing_profile(self, client):
        resp = await client.post("/api/v1/auth/login", json={"email": "bad"})
        assert resp.status_code == 400


# ─── MFA Enrollment ───────────────────────────────────────────────────────────


class TestMFAEnrollStart:
    async def test_returns_secret_and_uri(self, client):
        start = await _get_mock("start_mfa_enrollment")
        start.return_value = {
            "secret": "RANDOMBASE32SECRET",
            "provisioning_uri": "otpauth://totp/API_CHECKER:test@example.com?secret=...",
        }

        resp = await client.post("/api/v1/auth/mfa/enroll/start")

        assert resp.status_code == 200
        assert resp.json()["secret"] == "RANDOMBASE32SECRET"
        assert "provisioning_uri" in resp.json()


class TestMFAEnrollConfirm:
    async def test_confirm_with_valid_code(self, client):
        confirm = await _get_mock("confirm_mfa_enrollment")
        confirm.return_value = {
            **{"access_token": "a", "refresh_token": "r", "token_type": "bearer", "mfa_pending": False},
            "user": None,
        }

        resp = await client.post(
            "/api/v1/auth/mfa/enroll/confirm",
            json={"code": "123456", "secret": "SECRETSTAGED"},
        )

        assert resp.status_code == 200
        assert resp.json()["access_token"] == "a"
        assert resp.json()["mfa_pending"] is False

    async def test_rejects_bad_code_format(self, client):
        resp = await client.post(
            "/api/v1/auth/mfa/enroll/confirm",
            json={"code": "12", "secret": "S"},
        )
        assert resp.status_code == 422


# ─── MFA Verify (Login Second Factor) ─────────────────────────────────────────


class TestMFAVerify:
    async def test_verify_with_valid_code(self, client):
        verify = await _get_mock("perform_login_mfa")
        verify.return_value = _token_pair()

        resp = await client.post(
            "/api/v1/auth/mfa/verify",
            json={"email": "test@example.com", "code": "123456"},
        )

        assert resp.status_code == 200
        assert resp.json()["access_token"] == "access-token"
        verify.assert_awaited_once()

    async def test_rejects_invalid_email(self, client):
        resp = await client.post(
            "/api/v1/auth/mfa/verify",
            json={"email": "not-an-email", "code": "123456"},
        )
        assert resp.status_code == 422


# ─── Token Refresh ────────────────────────────────────────────────────────────


class TestRefresh:
    async def test_rotates_tokens(self, client):
        rot = await _get_mock("rotate_refresh_token")
        rot.return_value = ("new-access", "new-refresh")
        with patch(
            "app.api.endpoint.auth.jwt.decode",
            return_value={
                "sub": str(uuid.uuid4()),
                "scopes": build_user_scopes(make_user()),
            },
        ):
            resp = await client.post(
                "/api/v1/auth/refresh",
                json={"refresh_token": "old-refresh-token"},
            )

            assert resp.status_code == 200
            data = resp.json()
            assert data["access_token"] == "new-access"
            assert data["refresh_token"] == "new-refresh"
            assert data["mfa_pending"] is False

    async def test_marks_mfa_pending_when_scope_present(self, client):
        rot = await _get_mock("rotate_refresh_token")
        rot.return_value = ("a", "r")
        with patch(
            "app.api.endpoint.auth.jwt.decode",
            return_value={"scopes": [Scope.PENDING_MFA.value]},
        ):
            resp = await client.post(
                "/api/v1/auth/refresh",
                json={"refresh_token": "old"},
            )

            assert resp.json()["mfa_pending"] is True


# ─── Logout ───────────────────────────────────────────────────────────────────


class TestLogout:
    async def test_logout_revokes_tokens(self, client):
        revoke = await _get_mock("revoke_tokens")

        resp = await client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": "Bearer some-token"},
            json={"refresh_token": "rt"},
        )

        assert resp.status_code == 204
        revoke.assert_awaited_once()
