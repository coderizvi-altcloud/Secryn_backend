from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import (
    get_fully_authenticated_user,
    get_current_user,
)
from app.crud.user import (
    update_user,
    soft_delete_user,
    restore_user,
    get_user_by_id,
)
from app.models.user import User
from app.schemas.user import UserRead, UserUpdate

router = APIRouter(prefix="/users", tags=["Users"])


# ─── Profile ──────────────────────────────────────────────────────────────────


@router.get(
    "/me",
    response_model=UserRead,
    summary="Get current user profile",
)
async def get_profile(
    current_user: User = Depends(get_fully_authenticated_user),
):
    return current_user


@router.patch(
    "/me",
    response_model=UserRead,
    summary="Update current user profile",
)
async def update_profile(
    body: UserUpdate,
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    return await update_user(db, current_user, body)


# ─── Account Management ───────────────────────────────────────────────────────


@router.delete(
    "/me",
    response_model=UserRead,
    status_code=status.HTTP_200_OK,
    summary="Soft-delete current user account",
)
async def delete_account(
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    return await soft_delete_user(db, current_user)


@router.post(
    "/me/restore",
    response_model=UserRead,
    status_code=status.HTTP_200_OK,
    summary="Restore soft-deleted account",
)
async def restore_account(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Restore a soft-deleted account.

    Uses a still-valid access token (issued before deletion) to authenticate,
    then looks up the user record including soft-deleted ones and reactivates it.
    """
    user = await get_user_by_id(db, current_user.id, include_deleted=True)
    if user is None:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User record not found.",
        )
    return await restore_user(db, user)
