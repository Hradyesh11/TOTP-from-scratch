import unittest

from totp.hotp import dynamic_truncate, generate_hotp


class TestHOTP(unittest.TestCase):
    # Official RFC 4226 Appendix D test vectors (secret = b"12345678901234567890").
    RFC_4226_SECRET = b"12345678901234567890"
    RFC_4226_EXPECTED = [
        "755224",
        "287082",
        "359152",
        "969429",
        "338314",
        "254676",
        "287922",
        "162583",
        "399871",
        "520489",
    ]

    def test_rfc4226_appendix_d_vectors(self):
        for counter, expected in enumerate(self.RFC_4226_EXPECTED):
            with self.subTest(counter=counter):
                self.assertEqual(generate_hotp(self.RFC_4226_SECRET, counter), expected)

    def test_dynamic_truncate_rfc4226_example(self):
        # Example digest from RFC 4226 Section 5.4:
        # last byte = 0x5A -> offset = 0x0A (10) -> bytes[10:14] = 50 ef 7f 19 -> 0x50ef7f19 = 1357872921
        digest = bytes.fromhex("1f8698690e02ca16618550ef7f19da8e945b555a")
        self.assertEqual(dynamic_truncate(digest), 0x50EF7F19)
        self.assertEqual(0x50EF7F19 % 1_000_000, 872921)

    def test_preserves_leading_zeros(self):
        # Verify codes smaller than 100000 are zero-padded to 6 characters.
        code = generate_hotp(b"seed", counter=0, digits=6)
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            generate_hotp(b"", counter=0)
        with self.assertRaises(ValueError):
            generate_hotp(self.RFC_4226_SECRET, counter=-1)
        with self.assertRaises(ValueError):
            generate_hotp(self.RFC_4226_SECRET, counter=0, digits=4)
        with self.assertRaises(ValueError):
            generate_hotp(self.RFC_4226_SECRET, counter=0, algorithm="md5")


if __name__ == "__main__":
    unittest.main()
