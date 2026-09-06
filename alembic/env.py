import asyncio
from logging.config import fileConfig

from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context

from app.core.config import settings
from app.models import Base  # noqa: F401 — ensures all models are registered

# Alembic Config object
config = context.config

# Set up Python logging from the .ini file
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Target metadata for autogenerate support
target_metadata = Base.metadata

# ─── URL helpers ──────────────────────────────────────────────────────────────


def _build_url() -> str:
    """
    Convert the app's DATABASE_URL into an asyncpg-compatible URL.

    - postgresql://  →  postgresql+asyncpg://
    - Strips sslmode/channel_binding query params; re-adds `ssl=require`
      because the app connects over TLS (Neon) even in dev.
    """
    url = settings.DATABASE_URL
    if not url.startswith("postgresql+asyncpg://"):
        url = "postgresql+asyncpg://" + url[len("postgresql://"):]
    return url.split("?")[0] + "?ssl=require"


# ─── Offline migrations ───────────────────────────────────────────────────────


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode — emits SQL to stdout without a live connection."""
    url = _build_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


# ─── Online (async) migrations ───────────────────────────────────────────────


def do_run_migrations(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Create an async engine and run migrations against the live database."""
    url = _build_url()
    connectable = async_engine_from_config(
        {"sqlalchemy.url": url},
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Entrypoint for online mode — delegates to the async runner."""
    asyncio.run(run_async_migrations())


# ─── Main ─────────────────────────────────────────────────────────────────────

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
