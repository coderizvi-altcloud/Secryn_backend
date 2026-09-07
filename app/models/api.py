from __future__ import annotations

from typing import TYPE_CHECKING

from sqlalchemy.dialects.postgresql import BYTEA
from sqlalchemy import UUID, String, Boolean, Text, DateTime, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.mixin import UUIDPrimaryKeyMixin, DateTimeStampMixin
from app.models.base import Base
import datetime
import uuid

if TYPE_CHECKING:
    from app.models.user import User


class Api(Base, UUIDPrimaryKeyMixin, DateTimeStampMixin):
    __tablename__ = "apis"
    __table_args__ = (
        Index("ix_apis_user_id", "user_id"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    encrypted_key: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    nonce: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    auth_tag: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    kdf_salt: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    name: Mapped[str] = mapped_column(String(50), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_expired: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    period_cycle: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expiration_date: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_reminder_sent: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="api_keys", lazy="selectin")

    def __repr__(self) -> str:
        return f"<Api(id={self.id}, name={self.name!r}, user_id={self.user_id})>"


# NOTE - Changes made:
# 1. Fixed import paths to use relative imports (app.models.base, app.models.mixin)
# 2. Added user_id foreign key with CASCADE delete — links each API key to its owner
# 3. Added auth_tag (BYTEA) — AES-256-GCM produces ciphertext + nonce + auth_tag; all three
#    must be stored to decrypt. Without auth_tag you cannot verify data integrity.
# 4. Added description field (nullable) for optional user-provided notes about the key
# 5. Changed is_deleted default to False (was missing, caused NOT NULL constraint errors)
# 6. Added relationship back to User model for bidirectional traversal
# 7. Added index on user_id for fast lookup of a user's API keys
# 8. Added __repr__ for debugging convenience
# 9. Added last_reminder_sent (timestamptz, nullable) — tracks when the last
#    expiration-reminder email was sent to drive the period_cycle cadence.
