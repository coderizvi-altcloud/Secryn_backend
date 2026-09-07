from pathlib import Path

from pydantic_settings import BaseSettings
# •
# __file__ → absolute path of this file (app/core/config.py)
# •
# .resolve() → resolves symlinks, ensures it's absolute
# •
# .parent → app/core
# •
# .parent.parent.parent → up three levels: app/core/config.py → app/core → app → project root
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    APP_NAME: str
    APP_VERSION: str
    DEBUG: bool
    SECRET_KEY: str
    REFRESH_SECRET_KEY: str
    ALGORITHM: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int
    REFRESH_TOKEN_EXPIRE_DAYS: int
    REDIS_URL: str
    RATE_LIMIT_STORAGE_URI: str
    ENV: str
    ALLOWED_ORIGINS: list[str]
    DATABASE_URL: str

    HTTP_CLIENT_TIMEOUT: float = 10.0
    HTTP_CLIENT_MAX_RETRIES: int = 3

    # Google OAuth — optional server-side ID-token verification.
    # When set, the /auth/login route verifies the client-supplied Google
    # ID token against this client ID before creating/authenticating a user.
    GOOGLE_CLIENT_ID: str = ""

    # Comma-separated emails granted the `admin` scope (super-admin access).
    # Empty by default — admin routes are unreachable unless configured.
    ADMIN_EMAILS: str = ""

    GOOGLE_SMTP_EMAIL: str = ""
    GOOGLE_SMTP_PASSWORD: str = ""
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_FROM_EMAIL: str = ""

    REMINDER_CHECK_INTERVAL_MINUTES: int = 1
#it is not the name of the funciont it is the init funciot of the pydantic

    def model_post_init(self, __context):
        self.GOOGLE_SMTP_PASSWORD = self.GOOGLE_SMTP_PASSWORD.replace(" ", "")

    @property
    def admin_email_set(self) -> set[str]:
        """Admin emails as a lower-cased set for quick membership checks."""
        return {e.strip().lower() for e in self.ADMIN_EMAILS.split(",") if e.strip()}


    def is_admin_email(self, email: str) -> bool:
        """Whether the given (already-validated user) email is an admin."""
        return email.lower() in self.admin_email_set

    model_config = {"env_file": str(_PROJECT_ROOT / ".env"), "extra": "forbid"}


settings = Settings()


#the functions of the propery are the same name as the varibale but written in small
#since the function is called like this settings.admin_email_set like this and it take the email:str and then just runs
#like it uses
#to get the email we use settings.is_admin_email or settings.IS_ADMIN_EMAIL
#one will give the env value other will give the value passed through the function the property one
