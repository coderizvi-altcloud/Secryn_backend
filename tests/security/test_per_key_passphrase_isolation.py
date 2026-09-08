"""
Security regression tests: one passphrase must NEVER decrypt more than the
single key it was used to encrypt.

These tests exercise the real crypto (app.services.encryption) and the real
service layer (app.services.api.retrieve_api_key). Only the DB lookup is
stubbed, so the isolation guarantee is verified end to end in the backend.
"""

import datetime
import uuid

import pytest
from fastapi import HTTPException

import app.services.api as svc
from app.models.api import Api
from app.services.encryption import encrypt, generate_kdf_salt


async def _encrypted_record(user_id: uuid.UUID, plaintext: str, passphrase: str) -> Api:
    salt = generate_kdf_salt()
    ciphertext, nonce, auth_tag, salt = await encrypt(plaintext, passphrase, salt)
    now = datetime.datetime.now(datetime.timezone.utc)
    return Api(
        id=uuid.uuid4(),
        user_id=user_id,
        encrypted_key=ciphertext,
        nonce=nonce,
        auth_tag=auth_tag,
        kdf_salt=salt,
        name="test key",
        description=None,
        is_expired=False,
        period_cycle=now,
        expiration_date=now,
        is_deleted=False,
        last_reminder_sent=None,
        created_at=now,
        updated_at=now,
    )


@pytest.mark.asyncio
async def test_passphrase_only_opens_its_own_key(monkeypatch):
    user_id = uuid.uuid4()
    key_a = await _encrypted_record(user_id, "sk-LIVE-ALPHA", "passphrase-ALPHA")
    key_b = await _encrypted_record(user_id, "sk-LIVE-BETA", "passphrase-BETA")

    async def fake_get_by_id(db, api_id, include_deleted=False):
        return (
            key_a
            if api_id == key_a.id
            else key_b
            if api_id == key_b.id
            else None
        )

    monkeypatch.setattr("app.services.api.get_api_by_id", fake_get_by_id)

    assert await svc.retrieve_api_key(None, key_a.id, user_id, "passphrase-ALPHA") == "sk-LIVE-ALPHA"
    assert await svc.retrieve_api_key(None, key_b.id, user_id, "passphrase-BETA") == "sk-LIVE-BETA"


@pytest.mark.asyncio
async def test_key_a_passphrase_cannot_open_key_b(monkeypatch):
    user_id = uuid.uuid4()
    key_a = await _encrypted_record(user_id, "sk-LIVE-ALPHA", "passphrase-ALPHA")
    key_b = await _encrypted_record(user_id, "sk-LIVE-BETA", "passphrase-BETA")

    async def fake_get_by_id(db, api_id, include_deleted=False):
        return key_a if api_id == key_a.id else key_b

    monkeypatch.setattr("app.services.api.get_api_by_id", fake_get_by_id)

    with pytest.raises(HTTPException) as exc_a_on_b:
        await svc.retrieve_api_key(None, key_b.id, user_id, "passphrase-ALPHA")
    assert exc_a_on_b.value.status_code == 400

    with pytest.raises(HTTPException) as exc_b_on_a:
        await svc.retrieve_api_key(None, key_a.id, user_id, "passphrase-BETA")
    assert exc_b_on_a.value.status_code == 400


@pytest.mark.asyncio
async def test_wrong_passphrase_never_reveals(monkeypatch):
    user_id = uuid.uuid4()
    key_a = await _encrypted_record(user_id, "sk-LIVE-ALPHA", "passphrase-ALPHA")

    async def fake_get_by_id(db, api_id, include_deleted=False):
        return key_a

    monkeypatch.setattr("app.services.api.get_api_by_id", fake_get_by_id)

    with pytest.raises(HTTPException):
        await svc.retrieve_api_key(None, key_a.id, user_id, "definitely-wrong")


@pytest.mark.asyncio
async def test_ownership_check_blocks_other_users(monkeypatch):
    owner = uuid.uuid4()
    attacker = uuid.uuid4()
    key_a = await _encrypted_record(owner, "sk-LIVE-ALPHA", "passphrase-ALPHA")

    async def fake_get_by_id(db, api_id, include_deleted=False):
        return key_a

    monkeypatch.setattr("app.services.api.get_api_by_id", fake_get_by_id)

    with pytest.raises(HTTPException) as exc:
        await svc.retrieve_api_key(None, key_a.id, attacker, "passphrase-ALPHA")
    assert exc.value.status_code == 403