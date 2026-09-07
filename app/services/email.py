"""
Email service — sends API-key expiration reminders via Gmail SMTP.

Cadence:
    Each key's `period_cycle` (a DateTime interpreted as an elapsed
    duration) defines the interval at which reminders are sent. A key is
    "due" for a reminder when:
        - It is not expired and not deleted.
        - And enough time has elapsed since the last reminder
          (or it has never had one).

The background task polls periodically (REMINDER_CHECK_INTERVAL_MINUTES),
collects all active keys, and emails the owner for each due key.

Gmail SMTP requires an App Password (2FA must be enabled on the account):
    - Settings → Security → 2-Step Verification → App passwords
    - Use the 16-char app password in GOOGLE_SMTP_PASSWORD.
"""

import asyncio
import datetime

from email.message import EmailMessage

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import SessionLocal
from app.crud.api import get_active_api_keys
from app.models.api import Api

try:
    import aiosmtplib
except ImportError:  # pragma: no cover
    aiosmtplib = None

_SMTP_READY = bool(settings.GOOGLE_SMTP_EMAIL and settings.GOOGLE_SMTP_PASSWORD)


# ─── Interval helpers ──────────────────────────────────────────────────────────


def period_cycle_to_interval(period_cycle: datetime.datetime) -> datetime.timedelta:
    """
    Convert a DateTime field into an elapsed-time interval.

    The DateTime value is interpreted as an elapsed duration. The
    day-of-month encodes the number of whole days and the time-of-day
    encodes hours:minutes:seconds:
        - 0001-01-01 06:00:00 → 6 hours
        - 0001-01-02 06:00:00 → 1 day + 6 hours (30 hours)
        - 0001-01-01 00:30:00 → 30 minutes

    This lets a user specify a cadence in days and/or hours directly.
    """
    return datetime.timedelta(
        days=max(period_cycle.day - 1, 0),
        hours=period_cycle.hour,
        minutes=period_cycle.minute,
        seconds=period_cycle.second,
    )


# ─── Reminder due check ────────────────────────────────────────────────────────


def is_due_for_reminder(api: Api, now: datetime.datetime) -> bool:
    """
    Determine whether an API key needs a reminder email right now.

    A key is due when enough time has passed since its last reminder to
    span one full period_cycle interval. Keys with no prior reminder are
    due immediately.

    Args:
        api: The API key record.
        now: Current UTC datetime.

    Returns:
        True if a reminder should be sent now.
    """
    interval = period_cycle_to_interval(api.period_cycle)

    if api.last_reminder_sent is None:
        return True

    return (now - api.last_reminder_sent) >= interval


# ─── Email sending ─────────────────────────────────────────────────────────────


async def _send_email(to_address: str, subject: str, plain_body: str) -> None:
    """Send a plain-text email via Gmail SMTP (smtplib/aiosmtplib)."""
    if aiosmtplib is None:
        raise RuntimeError("aiosmtplib is not installed")

    message = EmailMessage()
    message["From"] = settings.SMTP_FROM_EMAIL or settings.GOOGLE_SMTP_EMAIL
    message["To"] = to_address
    message["Subject"] = subject
    message.set_content(plain_body)

    await aiosmtplib.send(
        message,
        hostname=settings.SMTP_HOST,
        port=settings.SMTP_PORT,
        username=settings.GOOGLE_SMTP_EMAIL,
        password=settings.GOOGLE_SMTP_PASSWORD,
        start_tls=True,
    )


def _format_reminder_body(api: Api, now: datetime.datetime) -> str:
    """Build the plain-text reminder body for a single API key."""
    days_left = (api.expiration_date - now).days
    days_left = max(days_left, 0)
    return (
        f"Hello {api.user.name or api.user.email},\n\n"
        f"This is a reminder that your API key '{api.name}' "
        f"will expire on {api.expiration_date.isoformat()} "
        f"({days_left} day(s) from now).\n\n"
        f"Please take action before it expires to avoid service disruption.\n\n"
        f"Best regards,\n{settings.APP_NAME}"
    )


# ─── Orchestration ─────────────────────────────────────────────────────────────


async def send_due_reminders(db: AsyncSession) -> int:
    """
    Check all active API keys and email their owner for each due key.

    Updates last_reminder_sent after a successful send so the same key is
    not re-emailed until a full period_cycle elapses again.

    Args:
        db: Async session (typically a fresh one per background tick).

    Returns:
        Number of reminder emails sent.
    """
    if not _SMTP_READY:
        return 0

    now = datetime.datetime.now(datetime.timezone.utc)
    keys = await get_active_api_keys(db)

    sent = 0
    for api in keys:
        if not is_due_for_reminder(api, now):
            continue

        try:
            await _send_email(
                api.user.email,
                subject=f"[{settings.APP_NAME}] Your API key '{api.name}' is expiring soon",
                plain_body=_format_reminder_body(api, now),
            )
        except Exception:
            continue

        api.last_reminder_sent = now
        await db.commit()
        sent += 1

    return sent


# ─── Background task loop ──────────────────────────────────────────────────────


async def reminder_loop(stop_event: asyncio.Event) -> None:
    """
    Periodically run the reminder pass.

    Runs forever until stop_event is set. Each tick uses its own DB session
    to avoid holding a transaction open across sleeps.

    Args:
        stop_event: asyncio.Event; when set, the loop exits cleanly.
    """
    interval = max(settings.REMINDER_CHECK_INTERVAL_MINUTES, 1) * 60

    while not stop_event.is_set():
        try:
            async with SessionLocal() as db:
                await send_due_reminders(db)
        except Exception:
            pass

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# 1. Gmail SMTP requires an App Password (NOT your account password).
# 2. aiosmtplib.send with start_tls=True handles STARTTLS on port 587.
# 3. period_cycle (DateTime) is interpreted as an elapsed duration:
#    - 0001-01-01 06:00:00 → every 6 hours
#    - 0001-01-01 00:30:00 → every 30 minutes
#    - 0001-01-02 00:00:00 → every 1 day (daily)
# 4. Reminders stop once a key is marked expired (is_expired=True) or deleted.
# 5. The reminder loop is lightweight and fault-tolerant — a failed email
#    for one key doesn't abort the pass, and the same key is retried on the
#    next tick.
#