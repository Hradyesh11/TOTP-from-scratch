import unittest

from totp import b32encode, generate_totp, verify_totp


class TestRFC6238Vectors(unittest.TestCase):
    """Official RFC 6238 Appendix B test vectors (8 digits, period=30, t0=0)."""

    SECRETS = {
        "sha1": b"12345678901234567890",
        "sha256": b"12345678901234567890123456789012",
        "sha512": b"1234567890123456789012345678901234567890123456789012345678901234",
    }

    # (timestamp, algorithm, expected_8_digit_totp)
    VECTORS = [
        (59, "sha1", "94287082"),
        (59, "sha256", "46119246"),
        (59, "sha512", "90693936"),
        (1111111109, "sha1", "07081804"),
        (1111111109, "sha256", "68084774"),
        (1111111109, "sha512", "25091201"),
        (1111111111, "sha1", "14050471"),
        (1111111111, "sha256", "67062674"),
        (1111111111, "sha512", "99943326"),
        (1234567890, "sha1", "89005924"),
        (1234567890, "sha256", "91819424"),
        (1234567890, "sha512", "93441116"),
        (2000000000, "sha1", "69279037"),
        (2000000000, "sha256", "90698825"),
        (2000000000, "sha512", "38618901"),
        (20000000000, "sha1", "65353130"),
        (20000000000, "sha256", "77737706"),
        (20000000000, "sha512", "47863826"),
    ]

    def test_rfc6238_appendix_b_generate_and_verify(self):
        for timestamp, algorithm, expected in self.VECTORS:
            raw_secret = self.SECRETS[algorithm]
            b32_secret = b32encode(raw_secret)
            with self.subTest(timestamp=timestamp, algorithm=algorithm):
                self.assertEqual(
                    generate_totp(raw_secret, timestamp=timestamp, digits=8, algorithm=algorithm),
                    expected,
                )
                self.assertEqual(
                    generate_totp(b32_secret, timestamp=timestamp, digits=8, algorithm=algorithm),
                    expected,
                )
                self.assertTrue(
                    verify_totp(
                        b32_secret,
                        expected,
                        timestamp=timestamp,
                        digits=8,
                        algorithm=algorithm,
                        window=0,
                    )
                )


if __name__ == "__main__":
    unittest.main()
