from unittest.mock import AsyncMock, patch

import pytest

from tests.conftest import make_user


@pytest.fixture(autouse=True)
def _patch_dependencies():
    with patch(
        "app.api.endpoint.users.update_user",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.users.soft_delete_user",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.users.restore_user",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.users.get_user_by_id",
        new=AsyncMock(),
    ):
        yield


async def _get_mock(name: str) -> AsyncMock:
    import app.api.endpoint.users as mod
    return getattr(mod, name)


# ─── Get Profile ──────────────────────────────────────────────────────────────


class TestGetProfile:
    async def test_returns_current_user(self, client, test_user):
        resp = await client.get("/api/v1/users/me")

        assert resp.status_code == 200
        data = resp.json()
        assert data["id"] == str(test_user.id)
        assert data["email"] == test_user.email
        assert data["mfa_enabled"] is True
        assert data["mfa_pending"] is False


# ─── Update Profile ───────────────────────────────────────────────────────────


class TestUpdateProfile:
    async def test_updates_profile(self, client, test_user):
        updated = make_user(name="New Name")
        update = await _get_mock("update_user")
        update.return_value = updated

        resp = await client.patch(
            "/api/v1/users/me",
            json={"name": "New Name"},
        )

        assert resp.status_code == 200
        assert resp.json()["name"] == "New Name"
        update.assert_awaited_once()
        # partial update schema is passed through as the 3rd arg (body)
        assert update.await_args.args[2].name == "New Name"

    async def test_rejects_empty_name(self, client):
        resp = await client.patch("/api/v1/users/me", json={"name": ""})
        assert resp.status_code == 422


# ─── Delete / Restore Account ─────────────────────────────────────────────────


class TestDeleteAccount:
    async def test_soft_deletes_and_returns_user(self, client):
        deleted_user = make_user(is_active=False)
        soft_delete = await _get_mock("soft_delete_user")
        soft_delete.return_value = deleted_user

        resp = await client.delete("/api/v1/users/me")

        assert resp.status_code == 200
        body = resp.json()
        assert body["is_active"] is False
        soft_delete.assert_awaited_once()


class TestRestoreAccount:
    async def test_restores_and_returns_user(self, client):
        restored_user = make_user(is_active=True)
        restore = await _get_mock("restore_user")
        restore.return_value = restored_user
        get_by_id = await _get_mock("get_user_by_id")
        get_by_id.return_value = make_user(is_active=False)

        resp = await client.post("/api/v1/users/me/restore")

        assert resp.status_code == 200
        assert resp.json()["is_active"] is True
        restore.assert_awaited_once()
        # restore looks up the soft-deleted user including deleted records
        assert get_by_id.await_args.kwargs["include_deleted"] is True
