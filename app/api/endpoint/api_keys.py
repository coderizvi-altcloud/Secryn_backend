import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import get_fully_authenticated_user
from app.crud.api import (
    get_api_by_id_with_owner,
    get_apis_by_user_id,
    update_api,
    soft_delete_api,
    restore_api,
)
from app.models.user import User
from app.schemas.api import ApiCreate, ApiRead, ApiUpdate, ApiDecrypt
from app.services.api import store_api_key, retrieve_api_key

router = APIRouter(prefix="/api-keys", tags=["API Keys"])


# ─── Create ───────────────────────────────────────────────────────────────────


@router.post(
    "",
    response_model=ApiRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new encrypted API key",
)
async def create_api_key(
    body: ApiCreate,
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    return await store_api_key(db, current_user.id, body)


# ─── List ─────────────────────────────────────────────────────────────────────


@router.get(
    "",
    response_model=list[ApiRead],
    summary="List current user's API keys",
)
async def list_api_keys(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_apis_by_user_id(db, current_user.id, skip=skip, limit=limit)


# ─── Read ─────────────────────────────────────────────────────────────────────


@router.get(
    "/{api_id}",
    response_model=ApiRead,
    summary="Get a single API key's metadata",
)
async def get_api_key(
    api_id: uuid.UUID,
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    api = await get_api_by_id_with_owner(db, api_id, current_user.id)
    if api is None:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key record not found.",
        )
    return api


# ─── Update ───────────────────────────────────────────────────────────────────


@router.patch(
    "/{api_id}",
    response_model=ApiRead,
    summary="Update API key metadata",
)
async def update_api_key(
    api_id: uuid.UUID,
    body: ApiUpdate,
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    api = await get_api_by_id_with_owner(db, api_id, current_user.id)
    if api is None:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key record not found.",
        )
    return await update_api(db, api, body)


# ─── Soft Delete ──────────────────────────────────────────────────────────────


@router.delete(
    "/{api_id}",
    response_model=ApiRead,
    status_code=status.HTTP_200_OK,
    summary="Soft-delete an API key",
)
async def delete_api_key(
    api_id: uuid.UUID,
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    api = await get_api_by_id_with_owner(db, api_id, current_user.id)
    if api is None:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key record not found.",
        )
    return await soft_delete_api(db, api)


# ─── Restore ──────────────────────────────────────────────────────────────────


@router.post(
    "/{api_id}/restore",
    response_model=ApiRead,
    status_code=status.HTTP_200_OK,
    summary="Restore a soft-deleted API key",
)
async def restore_api_key(
    api_id: uuid.UUID,
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    api = await get_api_by_id_with_owner(db, api_id, current_user.id, include_deleted=True)
    if api is None:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key record not found.",
        )
    return await restore_api(db, api)


# ─── Decrypt ──────────────────────────────────────────────────────────────────


@router.post(
    "/{api_id}/decrypt",
    status_code=status.HTTP_200_OK,
    summary="Decrypt and retrieve the plain-text API key",
)
async def decrypt_api_key(
    api_id: uuid.UUID,
    body: ApiDecrypt,
    current_user: User = Depends(get_fully_authenticated_user),
    db: AsyncSession = Depends(get_db),
):
    plaintext = await retrieve_api_key(db, api_id, current_user.id, body.passphrase)
    return {"api_key": plaintext}
