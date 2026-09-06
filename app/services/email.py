"""
Email service — sends API-key expiration reminders via Gmail SMTP.

Cadence:
    Each key's `period_cycle` (a Time, e.g. 06:00:00) defines the interval at
    which reminders are sent. A key is "due" for a reminder when:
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
import logging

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

logger = logging.getLogger(__name__)

_SMTP_READY = bool(settings.GOOGLE_SMTP_EMAIL and settings.GOOGLE_SMTP_PASSWORD)


# ─── Interval helpers ──────────────────────────────────────────────────────────


def period_cycle_to_interval(period_cycle: datetime.time) -> datetime.timedelta:
    """
    Convert a Time (00:00:00) into an elapsed-time interval.

    The Time value encodes hours:minutes:seconds as a duration.
    e.g. 24:00:00 is not possible on a clock, so 24h is entered as
    something like 00:00:00? Ambiguity alert.

    We interpret the Time's hour/minute/second as hours:minutes:seconds
    of elapsed time. So period_cycle=06:30:00 → 6h30m interval.
    If hour==0 and minute>0 we treat it as minutes; if hour>0 the hour
    field dominates. For a straight "every N hours" usage the user would
    enter 06:00:00 for 6 hours, 24:00:00 is unavailable (max 23:59:59),
    so 24h must be expressed as 00:00:00 meaning 24h is NOT representable.

    Practical guidance: enter the cycle as H:MM:SS where each unit is an
    elapsed duration, e.g. every 6 hours → 06:00:00, every 24 hours →
    treat 24 as out-of-range so we allow up to 23 hours per single value.
    For 24h the user should use 00:00:00 which we interpret as 24 hours
    (the default for a "daily" reminder).
    """
    if period_cycle.hour == 0 and period_cycle.minute == 0 and period_cycle.second == 0:
        # 00:00:00 → interpret as 24 hours (once per day)
        return datetime.timedelta(hours=24)

    return datetime.timedelta(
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
    logger.info("Reminder email sent to %s", to_address)


def _format_reminder_body(api: Api) -> str:
    """Build the plain-text reminder body for a single API key."""
    days_left = (api.expiration_date - datetime.date.today()).days
    days_left = max(days_left, 0)
    return (
        f"Hello {api.user.name or api.user.email},\n\n"
        f"This is a reminder that your API key '{api.name}' "
        f"will expire on {api.expiration_date.isoformat()} "
        f"({days_left} day(s) from today).\n\n"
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
        logger.warning("SMTP not configured — skipping reminder pass")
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
                plain_body=_format_reminder_body(api),
            )
        except Exception:
            logger.exception("Failed to send reminder for API key %s", api.id)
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
    logger.info("Reminder loop started")
    interval = max(settings.REMINDER_CHECK_INTERVAL_MINUTES, 1) * 60

    while not stop_event.is_set():
        try:
            async with SessionLocal() as db:
                sent = await send_due_reminders(db)
                if sent:
                    logger.info("Reminder pass sent %d email(s)", sent)
        except Exception:
            logger.exception("Reminder pass failed")

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


# ─── Notes ─────────────────────────────────────────────────────────────────────
#
# 1. Gmail SMTP requires an App Password (NOT your account password).
# 2. aiosmtplib.send with start_tls=True handles STARTTLS on port 587.
# 3. period_cycle (Time) is interpreted as an elapsed duration:
#    - 06:00:00 → every 6 hours
#    - 00:30:00 → every 30 minutes
#    - 00:00:00 → every 24 hours (daily)
# 4. Reminders stop once a key is marked expired (is_expired=True) or deleted.
# 5. The reminder loop is lightweight and fault-tolerant — a failed email
#    for one key doesn't abort the pass, and the same key is retried on the
#    next tick.
#