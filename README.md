# TOTP-from-scratch

An educational, from-scratch implementation of **TOTP (Time-Based One-Time Password, RFC 6238)** in Python — compatible with Google Authenticator, Authy, and standard 2FA apps.

## How TOTP Works

1. **Base32 Secret (`totp/base32.py`)**: Generates a 160-bit random key and encodes/decodes it using RFC 4648 Base32 (`A-Z`, `2-7`).
2. **HOTP & Dynamic Truncation (`totp/hotp.py`)**: Computes `HMAC(key, counter)` (RFC 4226) and dynamically extracts a 31-bit integer to produce a zero-padded 6-to-9-digit code.
3. **TOTP Time Step (`totp/totp.py`)**: Replaces HOTP's counter with `floor((unix_time - t0) / period)` (default `30` seconds) and verifies user codes in constant time (`hmac.compare_digest`) across a configurable clock-drift window.
4. **Provisioning URI & QR Code (`totp/uri.py`)**: Formats `otpauth://totp/...` URIs and renders terminal ASCII or PNG QR codes.

## Project Structure

```text
TOTP-from-scratch/
├── totp/
│   ├── __init__.py
│   ├── base32.py       # From-scratch RFC 4648 Base32 codec & secret generator
│   ├── hotp.py         # RFC 4226 HOTP & dynamic truncation
│   ├── totp.py         # RFC 6238 TOTP generator & constant-time verifier
│   └── uri.py          # otpauth:// URI builder & QR code export
├── tests/
│   ├── test_base32.py  # RFC 4648 test vectors & edge cases
│   ├── test_hotp.py    # RFC 4226 Appendix D test vectors
│   ├── test_totp.py    # Time-step, countdown, and drift-window tests
│   ├── test_uri.py     # otpauth:// URI & QR generation tests
│   └── test_rfc6238.py # Official RFC 6238 Appendix B test vectors (SHA1/256/512)
├── demo.py             # Interactive terminal QR + verification demo
├── requirements.txt
└── LICENSE
```

## Setup

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run the Demo

```powershell
python demo.py
```

Optional flag to also save a PNG QR image:

```powershell
python demo.py --save-qr totp_qr.png
```

## Quick Python Usage

```python
from totp import build_otpauth_uri, generate_secret, generate_totp, verify_totp

secret = generate_secret()
uri = build_otpauth_uri(secret, account_name="alice@example.com", issuer="MyApp")

code = generate_totp(secret)
assert verify_totp(secret, code)
```

## Run Tests

```powershell
python -m unittest discover -s tests -v
```

## Security Notes

- **Cryptographic randomness**: `generate_secret()` uses Python's `secrets.token_bytes()` (not `random`).
- **Timing-attack protection**: `verify_totp()` compares codes with `hmac.compare_digest()` and evaluates the full drift window without short-circuiting.
- **Production checklist**: Since this package is stateless, a real login server should also enforce **rate limiting** (to block brute-force guessing) and **replay protection** (store each user's last accepted time step so a code cannot be reused within the same 30s window), and encrypt stored secrets at rest.

