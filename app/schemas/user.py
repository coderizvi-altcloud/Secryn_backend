import datetime
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field, computed_field


class UserCreate(BaseModel):
    """Schema for creating a user from Google OAuth data."""
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "google_id": "110248495921234567890",
                "email": "test@gmail.com",
                "email_verified": True,
                "name": "Rahul Kumar",
                "picture_url": "https://lh3.googleusercontent.com/a/xxx",
                "given_name": "Rahul",
                "locale": "en",
                "last_name": "Kumar",
            }
        }
    )

    google_id: str = Field(min_length=1, max_length=255)
    email: EmailStr
    email_verified: bool = False
    name: str = Field(min_length=1, max_length=100)
    picture_url: str | None = None
    given_name: str | None = None
    locale: str | None = None
    last_name: str | None = None


class UserUpdate(BaseModel):
    """Schema for updating user profile fields (all optional)."""
    name: str | None = Field(default=None, min_length=1, max_length=100)
    picture_url: str | None = None
    given_name: str | None = Field(default=None, max_length=50)
    locale: str | None = Field(default=None, max_length=10)
    last_name: str | None = Field(default=None, max_length=50)


class UserRead(BaseModel):
    """Schema returned to clients — excludes sensitive/internal fields."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    created_at: datetime.datetime
    updated_at: datetime.datetime
    email: EmailStr
    email_verified: bool
    name: str
    picture_url: str | None = None
    given_name: str | None = None
    locale: str | None = None
    last_name: str | None = None
    is_active: bool
    mfa_enabled: bool

    @computed_field
    @property
    def mfa_pending(self) -> bool:
        """True when the user must still complete the mandatory MFA setup."""
        return not self.mfa_enabled


class TokenPair(BaseModel):
    """Standard authentication response with an optional MFA-pending flag."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    mfa_pending: bool


class MFAEnrollStartResponse(BaseModel):
    """Response for the first step of MFA enrollment — secret + QR URI."""
    secret: str
    provisioning_uri: str


class MFAEnrollConfirm(BaseModel):
    """Schema for confirming MFA enrollment with a verification code."""
    code: str = Field(min_length=6, max_length=6, description="6-digit TOTP code from the authenticator app")
    secret: str = Field(description="The staged secret returned by the enroll/start step")


class MFAVerify(BaseModel):
    """Schema for verifying an MFA code during login."""
    email: EmailStr
    code: str = Field(min_length=6, max_length=6, description="6-digit TOTP code from the authenticator app")


class MFADisable(BaseModel):
    """Schema for disabling MFA — requires a valid code to confirm intent."""
    code: str = Field(min_length=6, max_length=6, description="6-digit TOTP code from the authenticator app")


# NOTE - Changes made:
# 1. Changed google_id from uuid.UUID to str — Google OAuth IDs are strings like "110248495921234567890"
# 2. Made picture_url, given_name, locale, last_name optional (None) — matches nullable DB columns
# 3. Added Field constraints (min_length, max_length) for input validation
# 4. Added UserUpdate schema for partial profile updates (PATCH endpoints)
# 5. Completed UserRead schema — was missing email, email_verified, locale, last_name, is_active
# 6. Added descriptive docstrings to each schema
# 7. Fixed example google_id from random string to realistic Google OAuth ID format
# 8. MFA additions:
#    - UserRead exposes mfa_enabled AND an mfa_pending property (frontend force-routes
#      first-time users into the mandatory MFA setup wizard)
#    - mfa_secret is deliberately NOT exposed on UserRead — sensitive, shown only once
#    - Added TokenPair: standard login/enrollment response that carries mfa_pending
#    - Added MFAEnrollStartResponse (secret + provisioning_uri) for the first enroll step
#    - Added MFAEnrollConfirm (now requires the staged secret + code) for the second step
#    - Added MFAVerify (login second factor) and MFADisable (requires a valid code)
