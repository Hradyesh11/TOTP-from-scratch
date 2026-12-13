"""From-scratch RFC 4648 Base32 encoder, decoder, and secret generator.

Authenticator apps store shared secrets as Base32 strings (for example,
``JBSWY3DPEHPK3PXP``) because Base32 uses only uppercase letters A-Z and digits
2-7, avoiding confusing characters like 0/O, 1/I/l, and symbols.
"""

import secrets

BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_CHAR_TO_VALUE = {char: index for index, char in enumerate(BASE32_ALPHABET)}


def b32encode(data: bytes) -> str:
    """Encode raw bytes into an RFC 4648 Base32 string with '=' padding."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")
    if not data:
        return ""

    encoded_chars: list[str] = []
    bit_buffer = 0
    bits_in_buffer = 0

    for byte in data:
        # Shift existing bits left by 8 to make room for the next byte.
        bit_buffer = (bit_buffer << 8) | byte
        bits_in_buffer += 8

        # Pull out 5-bit groups from the left as soon as we have at least 5 bits.
        while bits_in_buffer >= 5:
            bits_in_buffer -= 5
            index = (bit_buffer >> bits_in_buffer) & 0x1F
            encoded_chars.append(BASE32_ALPHABET[index])

    # If fewer than 5 bits remain, pad the right side with zeros to form 5 bits.
    if bits_in_buffer > 0:
        index = (bit_buffer << (5 - bits_in_buffer)) & 0x1F
        encoded_chars.append(BASE32_ALPHABET[index])

    # RFC 4648 pads Base32 output with '=' so its total length is a multiple of 8.
    padding_needed = (-len(encoded_chars)) % 8
    encoded_chars.append("=" * padding_needed)
    return "".join(encoded_chars)


def b32decode(text: str) -> bytes:
    """Decode a Base32 string (case-insensitive, spaces/padding optional) to bytes."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")

    # Users often copy secrets in lowercase or grouped with spaces/hyphens.
    cleaned = text.strip().replace(" ", "").replace("-", "").upper()
    if not cleaned:
        return b""

    stripped = cleaned.rstrip("=")
    if "=" in stripped:
        raise ValueError("Invalid Base32 padding: '=' can only appear at the end")

    # Only 0, 2, 4, 5, or 7 Base32 characters (mod 8) can encode whole bytes.
    if len(stripped) % 8 in (1, 3, 6):
        raise ValueError(f"Invalid Base32 length: {len(stripped)} characters")

    decoded_bytes = bytearray()
    bit_buffer = 0
    bits_in_buffer = 0

    for char in stripped:
        if char not in _CHAR_TO_VALUE:
            raise ValueError(f"Invalid Base32 character: {char!r}")

        bit_buffer = (bit_buffer << 5) | _CHAR_TO_VALUE[char]
        bits_in_buffer += 5

        if bits_in_buffer >= 8:
            bits_in_buffer -= 8
            decoded_bytes.append((bit_buffer >> bits_in_buffer) & 0xFF)

    return bytes(decoded_bytes)


def generate_secret(num_bytes: int = 20) -> str:
    """Generate a cryptographically random Base32-encoded TOTP secret.

    Defaults to 20 bytes (160 bits), matching the HMAC-SHA1 key size
    recommended in RFC 4226 / RFC 6238 and used by Google Authenticator.
    """
    if num_bytes <= 0:
        raise ValueError("num_bytes must be positive")
    return b32encode(secrets.token_bytes(num_bytes))


def resolve_key(secret: str | bytes) -> bytes:
    """Convert a Base32 string or raw byte sequence into raw key bytes."""
    if isinstance(secret, str):
        return b32decode(secret)
    if isinstance(secret, (bytes, bytearray)):
        return bytes(secret)
    raise TypeError("secret must be a Base32 str or bytes")
