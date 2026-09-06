from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from .config import settings


def _async_database_url() -> str:
    """PostgreSQL URL compatible with the asyncpg driver.

    - postgresql://     → postgresql+asyncpg:// (async/driver)
    - Strips sslmode= / channel_binding= query params (asyncpg rejects them).
    - Re-adds `?ssl=require` because asyncpg needs the explicit flag (the app
      connects over TLS to Neon even in dev).
    """
    url = settings.DATABASE_URL
    if not url.startswith("postgresql+asyncpg://"):
        url = "postgresql+asyncpg://" + url[len("postgresql://"):]
    base = url.split("?")[0]
    return base + "?ssl=require"


engine = create_async_engine(_async_database_url(), echo=settings.DEBUG)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_db():
    async with SessionLocal() as db:
        yield db