import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text

from app.api.endpoint import api_router
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.middleware import SecurityHeadersMiddleware, configure_cors
from app.core.rate_limit import limiter
from app.services.email import reminder_loop
from app.utils.http_client import startup_http_client, shutdown_http_client


@asynccontextmanager
async def lifespan(app: FastAPI):
    await startup_http_client()

    reminder_stop = asyncio.Event()
    reminder_task = asyncio.create_task(reminder_loop(reminder_stop))

    try:
        yield
    finally:
        reminder_stop.set()
        reminder_task.cancel()
        await asyncio.gather(reminder_task, return_exceptions=True)
        await shutdown_http_client()


app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION, lifespan=lifespan)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SecurityHeadersMiddleware)
configure_cors(app)
register_exception_handlers(app)
app.include_router(api_router, prefix="/api/v1")


@app.get("/")
async def root():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "docs": "/docs",
    }


@app.get("/health")
async def health():
    """Liveness + dependency readiness probe for orchestrators/load balancers."""
    from app.core.database import engine
    from app.core.redis_client import redis_client

    checks: dict[str, str] = {}

    async def _db():
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            checks["database"] = "ok"
        except Exception as exc:  # noqa: BLE001
            checks["database"] = f"error: {type(exc).__name__}"

    async def _redis():
        try:
            await asyncio.wait_for(redis_client.ping(), timeout=3)
            checks["redis"] = "ok"
        except Exception as exc:  # noqa: BLE001
            checks["redis"] = f"error: {type(exc).__name__}"

    await asyncio.gather(_db(), _redis())

    status = "ok" if all(v == "ok" for v in checks.values()) else "degraded"
    return {"status": status, **checks}
