import asyncio
import datetime
import uuid
from typing import AsyncIterator

import pytest
from fastapi import FastAPI
from httpx import AsyncClient, ASGITransport

import main as app_module
from app.core.database import get_db
from app.core.security import (
    get_current_active_user,
    get_fully_authenticated_user,
    get_current_user,
)
from app.models.user import User
from app.models.api import Api


# ─── Test user factory ────────────────────────────────────────────────────────


def make_user(
    *,
    email: str = "test@example.com",
    name: str = "Test User",
    mfa_enabled: bool = True,
    is_active: bool = True,
) -> User:
    """Build a User ORM instance with realistic defaults for tests."""
    now = datetime.datetime.now(datetime.timezone.utc)
    user = User(
        id=uuid.uuid4(),
        google_id="test-google-id",
        email=email,
        email_verified=True,
        name=name,
        picture_url=None,
        given_name="Test",
        locale="en",
        last_name="User",
        is_active=is_active,
        mfa_enabled=mfa_enabled,
        created_at=now,
        updated_at=now,
    )
    return user


@pytest.fixture
def test_user() -> User:
    return make_user()


def make_api(*, user_id: uuid.UUID | None = None, name: str = "ambee api key") -> Api:
    """Build an Api ORM instance with valid defaults for serialization."""
    now = datetime.datetime.now(datetime.timezone.utc)
    return Api(
        id=uuid.uuid4(),
        user_id=user_id or uuid.uuid4(),
        encrypted_key=b"\x01\x02\x03",
        nonce=b"\x0a\x0b\x0c",
        auth_tag=b"\x10\x11\x12",
        kdf_salt=b"\x1a\x1b\x1c",
        name=name,
        description=None,
        is_expired=False,
        period_cycle=datetime.datetime(2026, 1, 1, 6, 0, 0, tzinfo=datetime.timezone.utc),
        expiration_date=datetime.datetime(2026, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc),
        is_deleted=False,
        last_reminder_sent=None,
        created_at=now,
        updated_at=now,
    )


@pytest.fixture
def test_api() -> Api:
    return make_api()


# ─── DB session stub ──────────────────────────────────────────────────────────


class FakeSession:
    """Minimal stand-in for the AsyncSession dependency (service layer mocked)."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


async def _override_db() -> AsyncIterator[FakeSession]:
    yield FakeSession()


# ─── App + client fixtures ────────────────────────────────────────────────────


@pytest.fixture
def app(test_user: User):
    application = app_module.app

    # Disable slowapi rate limiting so auth routes don't touch Redis.
    application.state.limiter.enabled = False

    async def _req_active_user():
        return test_user

    async def _req_full_user():
        return test_user

    async def _req_any_user():
        return test_user

    application.dependency_overrides[get_db] = _override_db
    application.dependency_overrides[get_current_active_user] = _req_active_user
    application.dependency_overrides[get_fully_authenticated_user] = _req_full_user
    application.dependency_overrides[get_current_user] = _req_any_user

    yield application

    application.state.limiter.enabled = True
    application.dependency_overrides.clear()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


# ─── Async event loop ─────────────────────────────────────────────────────────


@pytest.fixture
def event_loop():
    """Create a fresh event loop per test for pytest-asyncio compatibility."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()
