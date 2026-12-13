"""From-scratch RFC 4226 HOTP (HMAC-Based One-Time Password) implementation."""

import hashlib
import hmac

SUPPORTED_ALGORITHMS = {
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}


def dynamic_truncate(digest: bytes) -> int:
    """Extract a 31-bit unsigned integer from an HMAC digest (RFC 4226 Section 5.3).

    1. Read the lower 4 bits of the last byte as an offset (0..15).
    2. Slice 4 bytes starting at that offset.
    3. Mask out the most-significant bit (0x7F) to avoid signed-integer ambiguity.
    """
    if len(digest) < 20:
        raise ValueError("HMAC digest must be at least 20 bytes")

    offset = digest[-1] & 0x0F
    return (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )


def generate_hotp(
    key: bytes,
    counter: int,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    """Generate an RFC 4226 HOTP code for a raw byte key and integer counter."""
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes or bytearray")
    if not key:
        raise ValueError("key must not be empty")
    if counter < 0:
        raise ValueError("counter must be non-negative")
    if not (6 <= digits <= 9):
        raise ValueError("digits must be between 6 and 9")

    algo_key = algorithm.lower()
    if algo_key not in SUPPORTED_ALGORITHMS:
        supported = ", ".join(SUPPORTED_ALGORITHMS)
        raise ValueError(f"Unsupported algorithm {algorithm!r}; choose from: {supported}")

    # Step 1: Convert the integer counter into an 8-byte big-endian value.
    counter_bytes = counter.to_bytes(8, byteorder="big")

    # Step 2: Compute HMAC(key, counter_bytes).
    digest = hmac.new(key, counter_bytes, SUPPORTED_ALGORITHMS[algo_key]).digest()

    # Step 3: Dynamically truncate the digest into a 31-bit integer.
    binary_code = dynamic_truncate(digest)

    # Step 4: Take the last `digits` decimal digits, preserving leading zeros.
    otp = binary_code % (10**digits)
    return f"{otp:0{digits}d}"
