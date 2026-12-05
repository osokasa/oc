"""Small helpers for dates. Every time we store is UTC text like 2026-12-05T10:00:00Z."""
from datetime import datetime, timezone


def now_utc():
    """Current time in UTC, without microseconds."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(moment):
    """Turn a datetime into text like 2026-12-05T10:00:00Z."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    """Read a time string from a provider. Returns a UTC datetime, or None if unreadable."""
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        # Providers send UTC times without a time zone, so we add it.
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def normalize_time(text):
    """Provider time -> our format. Returns None if the time is missing or broken."""
    moment = parse_time(text)
    if moment is None:
        return None
    return to_iso(moment)


def days_between(older, newer):
    """Whole days from `older` to `newer` (both datetimes)."""
    return (newer - older).days


def is_future(moment, now, tolerance_minutes=5):
    """True for a time later than now (a broken source). Small clock differences are allowed."""
    return moment is not None and (moment - now).total_seconds() > tolerance_minutes * 60
