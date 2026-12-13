"""Interactive demo: scan a generated QR code and verify a live TOTP code."""

import argparse

from totp import (
    build_otpauth_uri,
    generate_secret,
    generate_totp,
    render_qr_ascii,
    save_qr_png,
    seconds_remaining,
    verify_totp,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Interactive TOTP-from-scratch demo")
    parser.add_argument("--account", default="student@example.com", help="Account label for the authenticator app")
    parser.add_argument("--issuer", default="TOTP-From-Scratch", help="Issuer name shown in the authenticator app")
    parser.add_argument("--save-qr", metavar="PATH", help="Optional path to save the QR code as a PNG image")
    args = parser.parse_args()

    secret = generate_secret()
    uri = build_otpauth_uri(secret, account_name=args.account, issuer=args.issuer)

    print("=== TOTP From Scratch Demo ===")
    print(f"Secret (Base32): {secret}")
    print(f"otpauth URI    : {uri}\n")
    print("Scan this QR code with Google Authenticator (or any TOTP app):\n")
    print(render_qr_ascii(uri))

    if args.save_qr:
        saved_path = save_qr_png(uri, args.save_qr)
        print(f"Saved QR image to: {saved_path}\n")

    current_code = generate_totp(secret)
    remaining = seconds_remaining()
    print(f"Reference code from Python: {current_code} (expires in {remaining}s)\n")

    try:
        user_code = input("Enter the 6-digit code from your app (or press Enter to quit): ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nExited.")
        return

    if not user_code:
        return

    if verify_totp(secret, user_code):
        print("Valid code! Your app and this Python implementation are in sync.")
    else:
        print("Invalid code. Double-check your device clock or try the next 30s code.")


if __name__ == "__main__":
    main()
