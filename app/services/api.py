"""
API key orchestration service.

Bridges the encryption layer (app.services.encryption) with the CRUD layer
(app.crud.api). The CRUD layer never sees plain-text keys — this service
encrypts before persisting and decrypts after fetching.

Flow for storing a key:
    1. Frontend sends the plain-text API key + passphrase.
    2. A random 16-byte KDF salt is generated for this record.
    3. PBKDF2(passphrase, salt) derives a 256-bit AES key.
    4. AES-256-GCM encrypts the key → (ciphertext, nonce, auth_tag).
    5. All four are passed to the CRUD layer for persistence.

Flow for retrieving a key:
    1. Frontend sends the API record ID + passphrase.
    2. This service fetches the Api record from the database.
    3. It decrypts using the stored salt + ciphertext + nonce + auth_tag.
    4. Returns the plain-text API key to the frontend.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.crud.api import create_api, get_api_by_id
from app.models.api import Api
from app.schemas.api import ApiCreate
from app.services.encryption import encrypt, decrypt, generate_kdf_salt


# ─── Encrypt + Store ────────────────────────────────────────────────────────────


async def store_api_key(
    db: AsyncSession,
    user_id: uuid.UUID,
    data: ApiCreate,
) -> Api:
    """
    Encrypt a plain-text API key and store it.

    Generates a per-record random salt, derives the AES key from the user's
    passphrase + salt, encrypts with AES-256-GCM, and stores all the encrypted
    material. The passphrase and plaintext are discarded.

    Args:
        db: Async database session.
        user_id: The owning user's ID.
        data: The ApiCreate schema containing the plain-text api_key and passphrase.

    Returns:
        The newly created Api record (with encrypted fields).
    """
    salt = generate_kdf_salt()
    ciphertext, nonce, auth_tag, _ = await encrypt(data.api_key, data.passphrase, salt)

    return await create_api(
        db=db,
        user_id=user_id,
        data=data,
        encrypted_payload=ciphertext,
        nonce=nonce,
        auth_tag=auth_tag,
        kdf_salt=salt,
    )


# ─── Fetch + Decrypt ───────────────────────────────────────────────────────────


async def retrieve_api_key(
    db: AsyncSession,
    api_id: uuid.UUID,
    user_id: uuid.UUID,
    passphrase: str,
) -> str:
    """
    Fetch an API record and decrypt the stored key.

    Uses the per-record KDF salt stored alongside the ciphertext. Verifies
    ownership before decryption. If the passphrase is wrong, the PBKDF2
    derivation produces the wrong key, and AES-GCM raises InvalidTag.

    Args:
        db: Async database session.
        api_id: The ID of the Api record to decrypt.
        user_id: The requesting user's ID (ownership check).
        passphrase: The user-supplied passphrase.

    Returns:
        The original plain-text API key.

    Raises:
        HTTPException(404): If the record doesn't exist or is soft-deleted.
        HTTPException(403): If the record belongs to a different user.
        HTTPException(400): If the passphrase is incorrect.
    """
    api = await get_api_by_id(db, api_id)

    if api is None or api.is_deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key record not found.",
        )

    if api.user_id != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this API key.",
        )

    try:
        plaintext = await decrypt(
            api.encrypted_key,
            api.nonce,
            api.auth_tag,
            passphrase,
            api.kdf_salt,
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incorrect passphrase. Unable to decrypt the API key.",
        )

    return plaintext


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# 1. The CRUD layer's create_api() already accepts pre-encrypted material
#    (encrypted_payload, nonce, auth_tag) — this service now also passes
#    the per-record KDF salt.
#
# 2. retrieve_api_key catches all exceptions from decrypt() (which raises
#    cryptography.exceptions.InvalidTag on wrong passphrase or tampered data)
#    and surfaces a generic 400 — never revealing whether the record exists,
#    the passphrase is wrong, or the data is corrupted.
#
# 3. Ownership is verified BEFORE decryption to prevent a user from spending
#    CPU time (PBKDF2 600k iterations) on someone else's records.
#
