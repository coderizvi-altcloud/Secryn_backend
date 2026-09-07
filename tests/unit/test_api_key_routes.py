import uuid
from unittest.mock import AsyncMock, patch

import pytest


@pytest.fixture(autouse=True)
def _patch_dependencies():
    """Patch service/CRUD functions used by the api_keys router."""
    with patch(
        "app.api.endpoint.api_keys.store_api_key",
        new=AsyncMock(return_value=None),
    ), patch(
        "app.api.endpoint.api_keys.get_apis_by_user_id",
        new=AsyncMock(return_value=[]),
    ), patch(
        "app.api.endpoint.api_keys.get_api_by_id_with_owner",
        new=AsyncMock(return_value=None),
    ), patch(
        "app.api.endpoint.api_keys.update_api",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.api_keys.soft_delete_api",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.api_keys.restore_api",
        new=AsyncMock(),
    ), patch(
        "app.api.endpoint.api_keys.retrieve_api_key",
        new=AsyncMock(return_value="sk-live-plaintext"),
    ):
        yield


async def _get_mock(name: str) -> AsyncMock:
    import app.api.endpoint.api_keys as mod
    return getattr(mod, name)


# ─── Create ───────────────────────────────────────────────────────────────────


class TestCreateApiKey:
    async def test_creates_and_returns_201(self, client, test_user, test_api):
        store = await _get_mock("store_api_key")
        store.return_value = test_api

        payload = {
            "api_key": "sk-live-abc",
            "passphrase": "super-secret-passphrase",
            "name": "ambee api key",
            "description": "Weather API",
            "period_cycle": "2026-01-01T06:00:00Z",
            "expiration_date": "2026-12-31T23:59:59Z",
        }
        resp = await client.post("/api/v1/api-keys", json=payload)

        assert resp.status_code == 201
        data = resp.json()
        assert store.await_args.args[1] == test_user.id
        assert store.await_args.args[2].name == "ambee api key"
        assert data["name"] == "ambee api key"
        assert data["encrypted_key"] == "AQID"  # base64 of b"\x01\x02\x03"

    async def test_rejects_invalid_payload(self, client):
        resp = await client.post(
            "/api/v1/api-keys",
            json={"name": "no key here"},
        )
        assert resp.status_code == 422

    async def test_rejects_short_passphrase(self, client):
        resp = await client.post(
            "/api/v1/api-keys",
            json={
                "api_key": "sk-x",
                "passphrase": "short",
                "name": "nope",
                "period_cycle": "2026-01-01T06:00:00Z",
                "expiration_date": "2026-12-31T23:59:59Z",
            },
        )
        assert resp.status_code == 422


# ─── List ─────────────────────────────────────────────────────────────────────


class TestListApiKeys:
    async def test_lists_user_keys(self, client, test_api):
        list_api = await _get_mock("get_apis_by_user_id")
        list_api.return_value = [test_api]

        resp = await client.get("/api/v1/api-keys")

        assert resp.status_code == 200
        body = resp.json()
        assert isinstance(body, list)
        assert len(body) == 1
        assert body[0]["name"] == test_api.name

    async def test_empty_list(self, client):
        resp = await client.get("/api/v1/api-keys")
        assert resp.status_code == 200
        assert resp.json() == []


# ─── Read ─────────────────────────────────────────────────────────────────────


class TestGetApiKey:
    async def test_returns_metadata(self, client, test_api):
        get_one = await _get_mock("get_api_by_id_with_owner")
        get_one.return_value = test_api

        resp = await client.get(f"/api/v1/api-keys/{test_api.id}")

        assert resp.status_code == 200
        get_one.assert_awaited_once()
        assert resp.json()["id"] == str(test_api.id)

    async def test_404_when_not_found(self, client):
        resp = await client.get(f"/api/v1/api-keys/{uuid.uuid4()}")
        assert resp.status_code == 404


# ─── Update ───────────────────────────────────────────────────────────────────


class TestUpdateApiKey:
    async def test_updates_metadata(self, client, test_api):
        get_one = await _get_mock("get_api_by_id_with_owner")
        get_one.return_value = test_api
        update = await _get_mock("update_api")
        update.return_value = test_api

        resp = await client.patch(
            f"/api/v1/api-keys/{test_api.id}",
            json={"name": "renamed key"},
        )

        assert resp.status_code == 200
        assert resp.json()["name"] == test_api.name
        assert get_one.await_count == 1

    async def test_404_when_not_found(self, client):
        resp = await client.patch(
            f"/api/v1/api-keys/{uuid.uuid4()}",
            json={"name": "x"},
        )
        assert resp.status_code == 404


# ─── Soft Delete ──────────────────────────────────────────────────────────────


class TestDeleteApiKey:
    async def test_soft_deletes(self, client, test_api):
        get_one = await _get_mock("get_api_by_id_with_owner")
        get_one.return_value = test_api
        soft_delete = await _get_mock("soft_delete_api")
        soft_delete.return_value = test_api

        resp = await client.delete(f"/api/v1/api-keys/{test_api.id}")

        assert resp.status_code == 200
        soft_delete.assert_awaited_once()

    async def test_404_when_not_found(self, client):
        resp = await client.delete(f"/api/v1/api-keys/{uuid.uuid4()}")
        assert resp.status_code == 404


# ─── Restore ──────────────────────────────────────────────────────────────────


class TestRestoreApiKey:
    async def test_restores_soft_deleted(self, client, test_api):
        get_one = await _get_mock("get_api_by_id_with_owner")
        get_one.return_value = test_api
        restore = await _get_mock("restore_api")
        restore.return_value = test_api

        resp = await client.post(f"/api/v1/api-keys/{test_api.id}/restore")

        assert resp.status_code == 200
        # restore lookup uses include_deleted=True
        assert get_one.await_args.kwargs["include_deleted"] is True

    async def test_404_when_not_found(self, client):
        resp = await client.post(f"/api/v1/api-keys/{uuid.uuid4()}/restore")
        assert resp.status_code == 404


# ─── Decrypt ──────────────────────────────────────────────────────────────────


class TestDecryptApiKey:
    async def test_decrypts_with_passphrase(self, client, test_api):
        retrieve = await _get_mock("retrieve_api_key")

        resp = await client.post(
            f"/api/v1/api-keys/{test_api.id}/decrypt",
            json={"passphrase": "super-secret-passphrase"},
        )

        assert resp.status_code == 200
        assert resp.json() == {"api_key": "sk-live-plaintext"}
        retrieve.assert_awaited_once()

    async def test_rejects_short_passphrase(self, client, test_api):
        resp = await client.post(
            f"/api/v1/api-keys/{test_api.id}/decrypt",
            json={"passphrase": "short"},
        )
        assert resp.status_code == 422
