"""
API Key CRUD operations.

Provides async database operations for the Api model including
creation, retrieval, updates, soft-delete, restore, listing, and counting.

Soft-delete strategy:
    API keys are soft-deleted by setting `is_deleted = True`.
    The encrypted key material (encrypted_key, nonce, auth_tag) is
    preserved for potential recovery or audit trails.

Security notes:
    - Plain-text API keys are NEVER stored — only the AES-256-GCM
      ciphertext, nonce, and auth_tag are persisted.
    - Decryption requires the user's master key, which is never
      stored in the database.
"""

import uuid
from typing import Sequence

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.api import Api
from app.models.user import User
from app.schemas.api import ApiCreate, ApiUpdate


# ─── Create ────────────────────────────────────────────────────────────────────


async def create_api(
    db: AsyncSession,
    user_id: uuid.UUID,
    data: ApiCreate,
    encrypted_payload: bytes,
    nonce: bytes,
    auth_tag: bytes,
    kdf_salt: bytes,
) -> Api:
    """
    Create a new encrypted API key entry.

    The caller is responsible for encrypting the plain-text API key
    using AES-256-GCM before calling this function. This CRUD layer
    only persists the encrypted material — it never sees the raw key.

    Args:
        db: Async database session.
        user_id: The UUID of the owning user.
        data: Validated input data (name, description, period, expiry).
        encrypted_payload: The AES-256-GCM ciphertext (encrypted API key).
        nonce: The 12-byte nonce used during encryption.
        auth_tag: The 16-byte GCM authentication tag.
        kdf_salt: The 16-byte per-record random salt for PBKDF2 key derivation.

    Returns:
        The newly created Api instance.

    Raises:
        LookupError: If no active user with the given user_id exists.
    """
    user_check = await db.execute(
        select(User.id).where(
            User.id == user_id,
            User.is_active.is_(True),
        )
    )
    if user_check.scalar_one_or_none() is None:
        raise LookupError("User not found or inactive")

    api = Api(
        user_id=user_id,
        encrypted_key=encrypted_payload,
        nonce=nonce,
        auth_tag=auth_tag,
        kdf_salt=kdf_salt,
        name=data.name,
        description=data.description,
        period_cycle=data.period_cycle,
        expiration_date=data.expiration_date,
    )

    db.add(api)
    await db.commit()
    await db.refresh(api)
    return api


# ─── Read ──────────────────────────────────────────────────────────────────────


async def get_api_by_id(
    db: AsyncSession,
    api_id: uuid.UUID,
    include_deleted: bool = False,
) -> Api | None:
    """
    Fetch an API key entry by its primary key.

    Args:
        db: Async database session.
        api_id: The API entry's UUID.
        include_deleted: If True, also returns soft-deleted entries.

    Returns:
        The Api if found, None otherwise.
    """
    stmt = select(Api).where(Api.id == api_id)

    if not include_deleted:
        stmt = stmt.where(Api.is_deleted.is_(False))

    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def get_api_by_id_with_owner(
    db: AsyncSession,
    api_id: uuid.UUID,
    user_id: uuid.UUID,
    include_deleted: bool = False,
) -> Api | None:
    """
    Fetch an API key entry and verify ownership.

    This is the standard lookup for authorization checks — it ensures
    the requesting user actually owns the API key they're trying to access.

    Args:
        db: Async database session.
        api_id: The API entry's UUID.
        user_id: The UUID of the user claiming ownership.
        include_deleted: If True, also returns soft-deleted entries.

    Returns:
        The Api if found AND owned by user_id, None otherwise.
    """
    stmt = (
        select(Api)
        .options(selectinload(Api.user))
        .where(
            Api.id == api_id,
            Api.user_id == user_id,
        )
    )

    if not include_deleted:
        stmt = stmt.where(Api.is_deleted.is_(False))

    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def get_apis_by_user_id(
    db: AsyncSession,
    user_id: uuid.UUID,
    skip: int = 0,
    limit: int = 50,
    include_deleted: bool = False,
) -> Sequence[Api]:
    """
    List all API key entries belonging to a specific user.

    Returns results ordered by creation date (newest first) with
    pagination support.

    Args:
        db: Async database session.
        user_id: The owning user's UUID.
        skip: Number of records to skip (offset). Defaults to 0.
        limit: Maximum records to return. Defaults to 50, max 100.
        include_deleted: If True, includes soft-deleted entries.

    Returns:
        A list of Api instances belonging to the user.
    """
    limit = min(limit, 100)

    stmt = (
        select(Api)
        .where(Api.user_id == user_id)
        .order_by(Api.created_at.desc())
        .offset(skip)
        .limit(limit)
    )

    if not include_deleted:
        stmt = stmt.where(Api.is_deleted.is_(False))

    result = await db.execute(stmt)
    return list(result.scalars().all())


# ─── Update ────────────────────────────────────────────────────────────────────


async def update_api(
    db: AsyncSession,
    api: Api,
    data: ApiUpdate,
) -> Api:
    """
    Update API key metadata (name, description, period, expiry).

    Only updates fields that are explicitly provided (non-None).
    The encrypted key material itself is never updated here —
    re-encryption should be handled by the service/encryption layer.

    Args:
        db: Async database session.
        api: The existing Api instance to update.
        data: Validated update data with only changed fields.

    Returns:
        The updated Api instance (refreshed from DB).
    """
    update_data = data.model_dump(exclude_unset=True)

    for field, value in update_data.items():
        setattr(api, field, value)

    await db.commit()
    await db.refresh(api)
    return api


async def mark_api_expired(db: AsyncSession, api: Api) -> Api:
    """
    Mark an API key entry as expired.

    Called by a background scheduler or cron job when the expiration_date
    has passed. The encrypted key is preserved but the entry is flagged
    so the application layer can stop using it.

    Args:
        db: Async database session.
        api: The Api instance to mark as expired.

    Returns:
        The updated Api instance.
    """
    if api.is_expired:
        return api

    api.is_expired = True
    await db.commit()
    await db.refresh(api)
    return api


# ─── Soft Delete / Restore ─────────────────────────────────────────────────────


async def soft_delete_api(
    db: AsyncSession,
    api: Api,
) -> Api:
    """
    Soft-delete an API key entry by setting is_deleted to True.

    The encrypted key material is preserved for audit trails and
    potential recovery. The entry will be hidden from normal queries
    but remains in the database.

    Args:
        db: Async database session.
        api: The Api instance to soft-delete.

    Returns:
        The soft-deleted Api instance.

    Raises:
        ValueError: If the entry is already soft-deleted.
    """
    if api.is_deleted:
        raise ValueError("API key entry is already deleted")

    api.is_deleted = True
    await db.commit()
    await db.refresh(api)
    return api


async def restore_api(
    db: AsyncSession,
    api: Api,
) -> Api:
    """
    Restore a soft-deleted API key entry.

    Only works on entries that were previously soft-deleted (is_deleted=True).
    The entry becomes visible in normal queries again.

    Args:
        db: Async database session.
        api: The soft-deleted Api instance to restore.

    Returns:
        The restored Api instance.

    Raises:
        ValueError: If the entry is not soft-deleted.
    """
    if not api.is_deleted:
        raise ValueError("API key entry is not deleted")

    api.is_deleted = False
    await db.commit()
    await db.refresh(api)
    return api


# ─── Count ─────────────────────────────────────────────────────────────────────


async def count_apis_by_user(
    db: AsyncSession,
    user_id: uuid.UUID,
    include_deleted: bool = False,
) -> int:
    """
    Count API key entries belonging to a specific user.

    Useful for enforcing per-user API key limits and for
    pagination metadata in list endpoints.

    Args:
        db: Async database session.
        user_id: The owning user's UUID.
        include_deleted: If True, counts soft-deleted entries too.

    Returns:
        The total number of matching API key entries.
    """
    stmt = (
        select(func.count())
        .select_from(Api)
        .where(Api.user_id == user_id)
    )

    if not include_deleted:
        stmt = stmt.where(Api.is_deleted.is_(False))

    result = await db.execute(stmt)
    return result.scalar_one()


async def count_expired_apis(db: AsyncSession) -> int:
    """
    Count all expired API key entries across all users.

    Useful for admin dashboards and for the background expiration
    scheduler to report how many keys have expired.

    Args:
        db: Async database session.

    Returns:
        The total number of expired API key entries.
    """
    stmt = select(func.count()).select_from(Api).where(Api.is_expired.is_(True))
    result = await db.execute(stmt)
    return result.scalar_one()


# ─── Reminder scheduling ───────────────────────────────────────────────────────


async def get_active_api_keys(
    db: AsyncSession,
) -> Sequence[Api]:
    """
    Find non-expired, non-deleted API keys for reminder processing.

    Returns all active keys with their owning user eager-loaded. Per-key
    reminder cadence (period_cycle) is computed by the email service.

    Args:
        db: Async database session.

    Returns:
        Sequence of active Api records with .user eager-loaded.
    """
    stmt = (
        select(Api)
        .options(selectinload(Api.user))
        .where(
            Api.is_deleted.is_(False),
            Api.is_expired.is_(False),
        )
    )
    result = await db.execute(stmt)
    return list(result.scalars().all())


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# Changes made from the original file:
#
# 1. FIXED create_api:
#    - Was checking `User.is_active == False` (inverted logic) → now checks `is_active.is_(True)`
#    - Completed the Api() constructor — was empty with no fields set
#    - Was `db.add(data)` (adding the schema, not the model) → now `db.add(api)`
#    - Added encrypted_payload, nonce, auth_tag as parameters — the caller must encrypt
#      the plain-text key before passing encrypted material to this function
#    - This enforces separation of concerns: CRUD never touches raw API keys
#
# 2. FIXED get_api_by_id (was get_api):
#    - Was calling `.scalar_one_or_none()` on the statement before executing
#    - Now properly awaits db.execute() then calls scalar_one_or_none() on the Result
#
# 3. FIXED get_api_by_id_with_owner (was get_api_with_owner):
#    - Was calling `selectinload(User.id)` which loads a scalar, not a relationship
#    - Now uses `selectinload(Api.user)` to properly eager-load the owner
#    - Added user_id filter to actually verify ownership
#    - Was checking `User.is_active == True` for existence but then raising on success
#      (inverted logic) — now just filters by user_id in the WHERE clause
#
# 4. FIXED get_apis_by_user_id (was get_list_of_api):
#    - Was `User.id == id` (wrong model, wrong column) → now `Api.user_id == user_id`
#    - Was `.scalars.all()` called on statement before executing → now on Result
#    - Added proper ordering, pagination, and soft-delete filtering
#
# 5. FIXED count_apis_by_user:
#    - Was missing `func` import → added `from sqlalchemy import func`
#    - Was referencing undefined `id` parameter → now takes `user_id`
#    - Was calling `.scalar_one_or_none()` on statement → now on Result
#
# 6. ADDED update_api:
#    - Partial update using `model_dump(exclude_unset=True)` — only changed fields
#    - Accepts Api instance to avoid redundant fetch query
#
# 7. ADDED mark_api_expired:
#    - Flags an entry as expired when its expiration_date has passed
#    - Idempotent — returns early if already expired
#    - Designed for background scheduler/cron job integration
#
# 8. ADDED soft_delete_api / restore_api:
#    - Soft-delete via is_deleted Boolean (matches model schema)
#    - Includes guard against double-delete / double-restore
#    - Preserves encrypted key material for audit and recovery
#
# 9. ADDED count_expired_apis:
#    - Counts expired entries across all users for admin dashboards
#
# 10. INDUSTRY PRACTICES APPLIED:
#     - All functions are async with proper `await` on db.execute()
#     - create_api accepts pre-encrypted material — CRUD layer never sees raw keys
#     - Consistent parameter naming (include_deleted vs is_deleted)
#     - Docstrings with Args/Returns/Raises sections (Google style)
#     - Type hints on all parameters and return values
#     - Functions take model instances where possible to avoid redundant queries
#     - Pagination has a hard cap (max 100) to prevent unbounded queries
#     - `scalars().all()` used correctly on Result objects
#     - Module-level docstring explains security model and soft-delete strategy
#
