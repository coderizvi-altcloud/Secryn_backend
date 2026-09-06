from fastapi import APIRouter, Depends, Query, Security
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import get_fully_authenticated_user, Scope
from app.crud.user import list_users, count_users
from app.crud.api import count_expired_apis

router = APIRouter(prefix="/admin", tags=["Admin"])


def _require_admin(
    _admin=Security(
        get_fully_authenticated_user,
        scopes=[Scope.ADMIN.value],
    ),
):
    return _admin


# ─── Stats ────────────────────────────────────────────────────────────────────


@router.get(
    "/stats",
    summary="System-wide statistics",
)
async def get_stats(
    _admin=Depends(_require_admin),
    db: AsyncSession = Depends(get_db),
):
    total_users = await count_users(db)
    total_active_users = await count_users(db, include_deleted=False)
    total_expired = await count_expired_apis(db)

    return {
        "total_users": total_users,
        "total_active_users": total_active_users,
        "expired_api_keys": total_expired,
    }


# ─── User Management ──────────────────────────────────────────────────────────


@router.get(
    "/users",
    summary="List all users (admin only)",
)
async def list_all_users(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    include_deleted: bool = Query(default=False),
    _admin=Depends(_require_admin),
    db: AsyncSession = Depends(get_db),
):
    users = await list_users(db, skip=skip, limit=limit, include_deleted=include_deleted)
    return [
        {
            "id": str(u.id),
            "email": u.email,
            "name": u.name,
            "is_active": u.is_active,
            "mfa_enabled": u.mfa_enabled,
            "created_at": u.created_at.isoformat(),
        }
        for u in users
    ]
