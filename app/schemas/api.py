import base64
import datetime
import uuid

from pydantic import BaseModel, Field, ConfigDict, field_serializer


class ApiCreate(BaseModel):
    """Schema for creating a new encrypted API key entry."""
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "ambee api key",
                "api_key": "sk-live-abc123def456ghi789",
                "passphrase": "my-secret-passphrase",
                "description": "Weather data API for production",
                "period_cycle": "2026-04-23T06:00:00Z",
                "expiration_date": "2026-04-23T23:59:59Z",
            }
        }
    )

    api_key: str = Field(min_length=1, max_length=255, description="Plain-text API key to encrypt")
    passphrase: str = Field(min_length=8, max_length=255, description="User-supplied passphrase (min 8 chars) for AES-256-GCM key derivation")
    name: str = Field(min_length=1, max_length=50)
    description: str | None = Field(default=None, max_length=500)
    period_cycle: datetime.datetime
    expiration_date: datetime.datetime


class ApiUpdate(BaseModel):
    """Schema for updating an API key entry (all optional)."""
    name: str | None = Field(default=None, min_length=1, max_length=50)
    description: str | None = Field(default=None, max_length=500)
    period_cycle: datetime.datetime | None = None
    expiration_date: datetime.datetime | None = None


class ApiRead(BaseModel):
    """Schema returned to clients — binary fields are base64-encoded for JSON safety."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    created_at: datetime.datetime
    updated_at: datetime.datetime
    name: str
    description: str | None = None
    encrypted_key: bytes  # serialized as base64
    nonce: bytes          # serialized as base64
    auth_tag: bytes       # serialized as base64
    kdf_salt: bytes       # serialized as base64
    is_expired: bool
    period_cycle: datetime.datetime
    expiration_date: datetime.datetime
    is_deleted: bool

    @field_serializer("encrypted_key", "nonce", "auth_tag", "kdf_salt")
    def encode_bytes(self, value: bytes) -> str:
        """Encode raw bytes as base64 for safe JSON transport."""
        return base64.b64encode(value).decode("ascii")


class ApiDecrypt(BaseModel):
    """Schema for decrypting a stored API key — the user supplies their passphrase."""
    passphrase: str = Field(min_length=8, max_length=255, description="The passphrase used during encryption")
