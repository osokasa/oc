"""Counts events per key in a time window, e.g. failed logins per user and IP."""
import threading
import time


class RateLimiter:
    """Allows at most max_events per key in a sliding time window."""

    def __init__(self, max_events, window_seconds):
        """Remember the limit; events start empty."""
        self.max_events = max_events
        self.window_seconds = window_seconds
        self.events = {}            # key -> list of event times
        self.lock = threading.Lock()  # requests run in several threads at once

    def recent(self, key):
        """Event times of a key that are still inside the window."""
        cutoff = time.monotonic() - self.window_seconds
        return [moment for moment in self.events.get(key, []) if moment > cutoff]

    def is_blocked(self, key):
        """True if the key already used up its events in the window."""
        with self.lock:
            return len(self.recent(key)) >= self.max_events

    def add(self, key):
        """Count one more event for the key."""
        with self.lock:
            self.events[key] = self.recent(key) + [time.monotonic()]

    def reset(self, key):
        """Forget the key (for example after a successful login)."""
        with self.lock:
            self.events.pop(key, None)


# 5 wrong passwords in 10 minutes block that username from that address.
failed_logins = RateLimiter(max_events=5, window_seconds=600)
# One address may send at most 5 registration requests per hour (stops account spam).
registrations = RateLimiter(max_events=5, window_seconds=3600)
# One user may start at most 10 scans in 10 minutes (protects the API quotas).
started_scans = RateLimiter(max_events=10, window_seconds=600)
