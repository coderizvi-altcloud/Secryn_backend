import datetime
from unittest.mock import AsyncMock, patch

import pytest


@pytest.fixture(autouse=True)
def _patch_dependencies():
    with patch(
        "app.api.endpoint.admin.count_users",
        new=AsyncMock(return_value=0),
    ), patch(
        "app.api.endpoint.admin.count_expired_apis",
        new=AsyncMock(return_value=0),
    ), patch(
        "app.api.endpoint.admin.list_users",
        new=AsyncMock(return_value=[]),
    ):
        yield


async def _get_mock(name: str) -> AsyncMock:
    import app.api.endpoint.admin as mod
    return getattr(mod, name)


# ─── Stats ────────────────────────────────────────────────────────────────────


class TestAdminStats:
    async def test_returns_stats(self, client):
        count = await _get_mock("count_users")
        count.return_value = 5
        expired = await _get_mock("count_expired_apis")
        expired.return_value = 2

        resp = await client.get("/api/v1/admin/stats")

        assert resp.status_code == 200
        body = resp.json()
        assert body["total_users"] == 5
        assert body["total_active_users"] == 5
        assert body["expired_api_keys"] == 2


# ─── List Users ───────────────────────────────────────────────────────────────


class TestAdminListUsers:
    async def test_lists_users(self, client):
        class FakeUser:
            id = "00000000-0000-0000-0000-000000000001"
            email = "a@example.com"
            name = "Alice"
            is_active = True
            mfa_enabled = True
            created_at = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)

        list_users = await _get_mock("list_users")
        list_users.return_value = [FakeUser()]

        resp = await client.get("/api/v1/admin/users")

        assert resp.status_code == 200
        body = resp.json()
        assert len(body) == 1
        assert body[0]["email"] == "a@example.com"
        assert body[0]["mfa_enabled"] is True

    async def test_empty(self, client):
        resp = await client.get("/api/v1/admin/users")
        assert resp.status_code == 200
        assert resp.json() == []
