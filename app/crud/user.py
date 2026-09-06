"""
User CRUD operations.

Provides async database operations for the User model including
creation, retrieval, updates, soft-delete, restore, and listing.

Soft-delete strategy:
    Users are soft-deleted by setting `is_active = False`.
    This preserves data integrity for cascaded API key records
    and allows account restoration without data loss.
"""

import uuid
from typing import Sequence

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.schemas.user import UserCreate, UserUpdate


# ─── Create ────────────────────────────────────────────────────────────────────


async def create_user(db: AsyncSession, data: UserCreate) -> User:
    """
    Create a new user from Google OAuth data.

    Checks for an existing user by google_id first to prevent duplicates.
    Raises ValueError if a user with the same google_id already exists
    and is active.

    Args:
        db: Async database session.
        data: Validated user data from Google OAuth flow.

    Returns:
        The newly created User instance.

    Raises:
        ValueError: If an active user with the same google_id already exists.
    """
    existing = await db.execute(
        select(User).where(
            User.google_id == data.google_id,
            User.is_active.is_(True),
        )
    )
    if existing.scalar_one_or_none() is not None:
        raise ValueError("User already exists with this Google ID")

    user = User(
        google_id=data.google_id,
        email=data.email,
        email_verified=data.email_verified,
        name=data.name,
        picture_url=data.picture_url,
        given_name=data.given_name,
        locale=data.locale,
        last_name=data.last_name,
    )

    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


# ─── Read ──────────────────────────────────────────────────────────────────────


async def get_user_by_id(
    db: AsyncSession,
    user_id: uuid.UUID,
    include_deleted: bool = False,
) -> User | None:
    """
    Fetch a user by their primary key (UUID).

    Args:
        db: Async database session.
        user_id: The user's UUID.
        include_deleted: If True, also returns soft-deleted users.

    Returns:
        The User if found, None otherwise.
    """
    stmt = select(User).where(User.id == user_id)

    if not include_deleted:
        stmt = stmt.where(User.is_active.is_(True))

    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def get_user_by_google_id(
    db: AsyncSession,
    google_id: str,
    include_deleted: bool = False,
) -> User | None:
    """
    Fetch a user by their Google OAuth ID.

    This is the primary lookup during the OAuth callback flow —
    Google provides the google_id on every sign-in, so we check
    if the user already exists before creating a new record.

    Args:
        db: Async database session.
        google_id: The Google OAuth subject ID (string).
        include_deleted: If True, also returns soft-deleted users.

    Returns:
        The User if found, None otherwise.
    """
    stmt = select(User).where(User.google_id == google_id)

    if not include_deleted:
        stmt = stmt.where(User.is_active.is_(True))

    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def get_user_by_email(
    db: AsyncSession,
    email: str,
    include_deleted: bool = False,
) -> User | None:
    """
    Fetch a user by their email address.

    Useful for checking email uniqueness during profile updates
    or as a fallback lookup when google_id is unavailable.

    Args:
        db: Async database session.
        email: The user's email address.
        include_deleted: If True, also returns soft-deleted users.

    Returns:
        The User if found, None otherwise.
    """
    stmt = select(User).where(User.email == email)

    if not include_deleted:
        stmt = stmt.where(User.is_active.is_(True))

    result = await db.execute(stmt)
    return result.scalar_one_or_none()


# ─── Update ────────────────────────────────────────────────────────────────────


async def update_user(
    db: AsyncSession,
    user: User,
    data: UserUpdate,
) -> User:
    """
    Update user profile fields.

    Only updates fields that are explicitly provided (non-None) in the
    schema. This allows partial updates — sending only the fields that
    changed leaves everything else untouched.

    Args:
        db: Async database session.
        user: The existing User instance to update.
        data: Validated update data with only changed fields.

    Returns:
        The updated User instance (refreshed from DB).
    """
    update_data = data.model_dump(exclude_unset=True)

    for field, value in update_data.items():
        setattr(user, field, value)

    await db.commit()
    await db.refresh(user)
    return user


# ─── Soft Delete / Restore ─────────────────────────────────────────────────────


async def soft_delete_user(
    db: AsyncSession,
    user: User,
) -> User:
    """
    Soft-delete a user by setting is_active to False.

    The user's record and all associated API keys are preserved in the
    database. The CASCADE on the Api.user_id FK ensures API keys are
    also effectively hidden from active queries.

    Args:
        db: Async database session.
        user: The User instance to soft-delete.

    Returns:
        The soft-deleted User instance.

    Raises:
        ValueError: If the user is already inactive.
    """
    if not user.is_active:
        raise ValueError("User is already inactive")

    user.is_active = False
    await db.commit()
    await db.refresh(user)
    return user


async def restore_user(
    db: AsyncSession,
    user: User,
) -> User:
    """
    Restore a soft-deleted user by setting is_active back to True.

    Only works on users that were previously soft-deleted (is_active=False).

    Args:
        db: Async database session.
        user: The soft-deleted User instance to restore.

    Returns:
        The restored User instance.

    Raises:
        ValueError: If the user is already active.
    """
    if user.is_active:
        raise ValueError("User is already active")

    user.is_active = True
    await db.commit()
    await db.refresh(user)
    return user


# ─── List / Count ──────────────────────────────────────────────────────────────


async def list_users(
    db: AsyncSession,
    skip: int = 0,
    limit: int = 50,
    include_deleted: bool = False,
) -> Sequence[User]:
    """
    List users with pagination.

    Returns a paginated list of users ordered by creation date (newest first).

    Args:
        db: Async database session.
        skip: Number of records to skip (offset). Defaults to 0.
        limit: Maximum number of records to return. Defaults to 50, max 100.
        include_deleted: If True, includes soft-deleted users.

    Returns:
        A list of User instances.
    """
    limit = min(limit, 100)

    stmt = select(User).order_by(User.created_at.desc()).offset(skip).limit(limit)

    if not include_deleted:
        stmt = stmt.where(User.is_active.is_(True))

    result = await db.execute(stmt)
    return list(result.scalars().all())


async def count_users(
    db: AsyncSession,
    include_deleted: bool = False,
) -> int:
    """
    Count total users.

    Useful for admin dashboards and pagination metadata.

    Args:
        db: Async database session.
        include_deleted: If True, counts soft-deleted users too.

    Returns:
        The total number of matching users.
    """
    stmt = select(func.count()).select_from(User)

    if not include_deleted:
        stmt = stmt.where(User.is_active.is_(True))

    result = await db.execute(stmt)
    return result.scalar_one()


# ─── Bulk / Utility ────────────────────────────────────────────────────────────


async def user_exists_by_google_id(db: AsyncSession, google_id: str) -> bool:
    """
    Quick existence check by Google ID.

    More efficient than fetching the full User object when you only
    need to know whether a user exists (e.g., during OAuth callback
    to decide between create vs. login).

    Args:
        db: Async database session.
        google_id: The Google OAuth subject ID.

    Returns:
        True if an active user with that google_id exists.
    """
    stmt = select(func.count()).select_from(User).where(
        User.google_id == google_id,
        User.is_active.is_(True),
    )
    result = await db.execute(stmt)
    return result.scalar_one() > 0


async def user_exists_by_email(db: AsyncSession, email: str) -> bool:
    """
    Quick existence check by email.

    Useful for validating email uniqueness during profile updates
    before hitting a unique constraint violation.

    Args:
        db: Async database session.
        email: The email address to check.

    Returns:
        True if an active user with that email exists.
    """
    stmt = select(func.count()).select_from(User).where(
        User.email == email,
        User.is_active.is_(True),
    )
    result = await db.execute(stmt)
    return result.scalar_one() > 0


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# Changes made from the original file:
#
# 1. FIXED create_user:
#    - Removed erroneous `user_id` parameter (UUID is auto-generated by the model)
#    - Completed the User() constructor with all fields from UserCreate schema
#    - Changed duplicate check from `is_active.is_(None)` to `is_active.is_(True)`
#    - Changed duplicate check from `User.id == user_id` to `User.google_id == data.google_id`
#
# 2. FIXED get_user_by_id:
#    - Changed `is_active.is_(None)` to `is_active.is_(True)` — is_active is a Boolean, not nullable
#    - Fixed typo: `scalar_one_on_none` → `scalar_one_or_none()`
#    - Fixed missing `await` on `db.execute()`
#    - Fixed missing return statement on the `not is_deleted` branch
#    - Renamed param `is_deleted` to `include_deleted` for clarity (inverted boolean was confusing)
#
# 3. FIXED get_user_by_google_id:
#    - Second branch was overwriting `stmt` without the google_id filter — now both branches preserve it
#    - Changed `is_active.is_(None)` to `is_active.is_(True)`
#    - Renamed param to `include_deleted` for consistency
#
# 4. FIXED get_user_by_email:
#    - Added missing parameters (email, db, include_deleted)
#    - Was referencing undefined variable `id` instead of `email`
#    - Was referencing undefined variable `include_deleted`
#    - Incomplete `stmt =` on else branch
#
# 5. FIXED list_users (was list_user):
#    - Completed the select() statement with proper Model reference
#    - Added ordering by created_at DESC (newest first)
#    - Added proper pagination with offset/limit
#    - Added cap on limit (max 100) to prevent abuse
#    - Added return statement
#
# 6. FIXED soft_delete_user:
#    - Was calling undefined `get_user()` → now takes User instance directly
#    - Was setting `deleted_at` (field doesn't exist) → now sets `is_active = False`
#    - Was calling undefined `_now()` → removed (not needed with Boolean field)
#    - Added guard against double-delete
#
# 7. FIXED restore_user:
#    - Was calling undefined `get_user()` with `include_deleted` param → now takes User instance
#    - Was setting `deleted_at = None` → now sets `is_active = True`
#    - Added guard against double-restore
#
# 8. ADDED update_user:
#    - Partial update support using `model_dump(exclude_unset=True)` — only sends changed fields
#    - Accepts a User instance directly (caller fetches once, updates, avoids extra query)
#
# 9. ADDED count_users:
#    - Returns total user count with optional soft-delete filtering
#    - Useful for admin dashboards and pagination metadata
#
# 10. ADDED user_exists_by_google_id and user_exists_by_email:
#     - Lightweight existence checks using COUNT instead of fetching full ORM objects
#     - More efficient for OAuth callback flow (check exists → create or login)
#     - Useful for uniqueness validation before hitting constraint violations
#
# 11. INDUSTRY PRACTICES APPLIED:
#     - All functions are async with proper `await` on db.execute()
#     - Consistent parameter naming (include_deleted vs is_deleted)
#     - Docstrings with Args/Returns/Raises sections (Google style)
#     - Type hints on all parameters and return values
#     - Functions take User instances where possible to avoid redundant queries
#     - Soft-delete uses Boolean field (is_active) — cleaner than nullable datetime
#     - Pagination has a hard cap (max 100) to prevent unbounded queries
#     - `scalars().all()` used correctly on Result objects (not on statements)
#     - Module-level docstring explains the soft-delete strategy
#
