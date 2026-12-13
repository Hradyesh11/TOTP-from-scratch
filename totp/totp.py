"""From-scratch RFC 6238 TOTP (Time-Based One-Time Password) implementation."""

import hmac
import math
import time

from .base32 import resolve_key
from .hotp import generate_hotp


def _elapsed_seconds(timestamp: float | None, period: int, t0: int) -> int:
    """Validate timing inputs and return whole seconds elapsed since t0."""
    if period <= 0:
        raise ValueError("period must be positive")
    current = time.time() if timestamp is None else timestamp
    elapsed = math.floor(current) - t0
    if elapsed < 0:
        raise ValueError("timestamp must not be before t0")
    return elapsed


def time_step(timestamp: float | None = None, period: int = 30, t0: int = 0) -> int:
    """Calculate the current TOTP time-step counter T = floor((t - t0) / period)."""
    return _elapsed_seconds(timestamp, period, t0) // period


def seconds_remaining(timestamp: float | None = None, period: int = 30, t0: int = 0) -> int:
    """Return how many seconds remain in the active time-step window (1..period)."""
    elapsed = _elapsed_seconds(timestamp, period, t0)
    return period - (elapsed % period)


def generate_totp(
    secret: str | bytes,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
    t0: int = 0,
) -> str:
    """Generate a TOTP code for the given secret and timestamp (defaults to now)."""
    key = resolve_key(secret)
    counter = time_step(timestamp=timestamp, period=period, t0=t0)
    return generate_hotp(key, counter, digits=digits, algorithm=algorithm)


def verify_totp(
    secret: str | bytes,
    code: str,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
    window: int = 1,
    t0: int = 0,
) -> bool:
    """Verify a user-supplied TOTP code within +/- `window` time steps.

    Uses `hmac.compare_digest` for constant-time comparison to guard against
    timing side-channel attacks.
    """
    if not isinstance(code, str):
        raise TypeError("code must be a str")
    if window < 0:
        raise ValueError("window must be non-negative")

    normalized_code = code.strip()
    if len(normalized_code) != digits or not normalized_code.isdigit():
        return False

    key = resolve_key(secret)
    current_step = time_step(timestamp=timestamp, period=period, t0=t0)

    # Check every step in the drift window without short-circuiting.
    matched = False
    for offset in range(-window, window + 1):
        candidate_step = current_step + offset
        if candidate_step < 0:
            continue
        expected = generate_hotp(key, candidate_step, digits=digits, algorithm=algorithm)
        matched |= hmac.compare_digest(expected, normalized_code)
    return matched
