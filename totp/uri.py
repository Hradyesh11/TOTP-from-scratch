"""Google Authenticator otpauth:// URI builder and QR code export helpers."""

import io
from pathlib import Path
from urllib.parse import quote, urlencode

from .base32 import b32encode, resolve_key
from .hotp import SUPPORTED_ALGORITHMS


def build_otpauth_uri(
    secret: str | bytes,
    account_name: str,
    issuer: str | None = None,
    algorithm: str = "sha1",
    digits: int = 6,
    period: int = 30,
) -> str:
    """Build a Key Uri Format string (otpauth://totp/...) for authenticator apps."""
    if not account_name or not account_name.strip():
        raise ValueError("account_name must not be empty")
    if not (6 <= digits <= 9):
        raise ValueError("digits must be between 6 and 9")
    if period <= 0:
        raise ValueError("period must be positive")

    algo_key = algorithm.lower()
    if algo_key not in SUPPORTED_ALGORITHMS:
        supported = ", ".join(SUPPORTED_ALGORITHMS)
        raise ValueError(f"Unsupported algorithm {algorithm!r}; choose from: {supported}")

    # Normalize the secret to unpadded uppercase Base32, as expected by authenticator apps.
    raw_secret = resolve_key(secret)

    if not raw_secret:
        raise ValueError("secret must not be empty")
    clean_secret = b32encode(raw_secret).rstrip("=")

    account = account_name.strip()
    if issuer is not None:
        clean_issuer = issuer.strip()
        if not clean_issuer:
            raise ValueError("issuer must not be empty when provided")
        if ":" in clean_issuer:
            raise ValueError("issuer must not contain ':'")
        label = f"{quote(clean_issuer, safe='')}:{quote(account, safe='')}"
    else:
        clean_issuer = None
        label = quote(account, safe="")

    params: dict[str, str | int] = {"secret": clean_secret}
    if clean_issuer is not None:
        params["issuer"] = clean_issuer
    if algo_key != "sha1":
        params["algorithm"] = algo_key.upper()
    if digits != 6:
        params["digits"] = digits
    if period != 30:
        params["period"] = period

    return f"otpauth://totp/{label}?{urlencode(params)}"


def render_qr_ascii(uri: str, invert: bool = True) -> str:
    """Render an otpauth:// URI as an ASCII/Unicode QR code for terminal display."""
    import qrcode

    qr = qrcode.QRCode(border=1)
    qr.add_data(uri)
    qr.make(fit=True)

    buffer = io.StringIO()
    qr.print_ascii(out=buffer, invert=invert)
    return buffer.getvalue()


def save_qr_png(uri: str, output_path: str | Path) -> Path:
    """Save an otpauth:// URI as a scannable PNG QR code image."""
    import qrcode

    destination = Path(output_path)
    qr = qrcode.QRCode(border=2, box_size=10)
    qr.add_data(uri)
    qr.make(fit=True)

    image = qr.make_image(fill_color="black", back_color="white")
    image.save(destination)
    return destination
