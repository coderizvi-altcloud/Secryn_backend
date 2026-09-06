from fastapi import APIRouter

from app.api.endpoint.auth import router as auth_router
from app.api.endpoint.users import router as users_router
from app.api.endpoint.api_keys import router as api_keys_router
from app.api.endpoint.admin import router as admin_router

api_router = APIRouter()
api_router.include_router(auth_router)
api_router.include_router(users_router)
api_router.include_router(api_keys_router)
api_router.include_router(admin_router)
