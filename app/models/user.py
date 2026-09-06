from __future__ import annotations

from typing import TYPE_CHECKING

from sqlalchemy import String, Boolean, Text, Index
from sqlalchemy.dialects.postgresql import BYTEA
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.mixin import DateTimeStampMixin, UUIDPrimaryKeyMixin
from app.models.base import Base
import uuid

if TYPE_CHECKING:
    from app.models.api import Api


class User(Base, DateTimeStampMixin, UUIDPrimaryKeyMixin):
    __tablename__ = "users"
    __table_args__ = (
        Index("ix_users_google_id", "google_id"),
    )

    google_id: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True, unique=True)
    email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    picture_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    given_name: Mapped[str | None] = mapped_column(String(50), nullable=True)
    locale: Mapped[str | None] = mapped_column(String(10), nullable=True)
    last_name: Mapped[str | None] = mapped_column(String(50), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    encrypted_mfa_secret: Mapped[bytes | None] = mapped_column(BYTEA, nullable=True)
    mfa_secret_nonce: Mapped[bytes | None] = mapped_column(BYTEA, nullable=True)
    mfa_secret_auth_tag: Mapped[bytes | None] = mapped_column(BYTEA, nullable=True)

    api_keys: Mapped[list["Api"]] = relationship("Api", back_populates="user", lazy="selectin")

    def __repr__(self) -> str:
        return f"<User(id={self.id}, email={self.email!r})>"


# NOTE - Changes made:
# 1. Fixed import paths to use relative imports (app.models.base, app.models.mixin)
# 2. Changed google_id from UUID to String(255) — Google OAuth IDs are strings, not UUIDs
# 3. Made picture_url, given_name, locale, last_name nullable — not always provided by Google
# 4. Increased name max length from 50 to 100 to accommodate full names
# 5. Added is_active field for soft-delete capability (disable account without deleting data)
# 6. Added relationship to Api model for easy user->api_keys traversal
# 7. Added composite index on google_id for fast OAuth lookups
# 8. Added __repr__ for debugging convenience
# 9. ADDED MFA fields:
#    - mfa_enabled: whether TOTP MFA is active for this user (defaults to False)
#    - encrypted_mfa_secret: the TOTP base32 secret encrypted with AES-256-GCM
#      using a server-managed key (derived from SECRET_KEY). Never returned from
#      read endpoints after enrollment.
#    - mfa_secret_nonce: the nonce used for AES-256-GCM encryption of the MFA secret
#    - mfa_secret_auth_tag: the GCM authentication tag for MFA secret integrity
#    All three BYTEA columns are nullable — set during enrollment, cleared on MFA disable.