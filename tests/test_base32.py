import base64
import unittest

from totp.base32 import b32decode, b32encode, generate_secret


class TestBase32(unittest.TestCase):
    # Official RFC 4648 Section 10 test vectors.
    RFC_4648_VECTORS = [
        (b"", ""),
        (b"f", "MY======"),
        (b"fo", "MZXQ===="),
        (b"foo", "MZXW6==="),
        (b"foob", "MZXW6YQ="),
        (b"fooba", "MZXW6YTB"),
        (b"foobar", "MZXW6YTBOI======"),
    ]

    def test_rfc4648_encode_vectors(self):
        for raw, expected in self.RFC_4648_VECTORS:
            with self.subTest(raw=raw):
                self.assertEqual(b32encode(raw), expected)

    def test_rfc4648_decode_vectors(self):
        for expected, encoded in self.RFC_4648_VECTORS:
            with self.subTest(encoded=encoded):
                self.assertEqual(b32decode(encoded), expected)

    def test_matches_stdlib_on_binary_data(self):
        sample = bytes(range(256))
        expected = base64.b32encode(sample).decode("ascii")
        self.assertEqual(b32encode(sample), expected)
        self.assertEqual(b32decode(expected), sample)

    def test_decode_is_forgiving_for_human_input(self):
        # Lowercase, spaces, hyphens, and omitted '=' padding should all decode.
        self.assertEqual(b32decode("jbsw y3dp-ehpk 3pxp"), b"Hello!\xde\xad\xbe\xef")
        self.assertEqual(b32decode("mzxw6"), b"foo")

    def test_invalid_inputs_raise_value_error(self):
        for bad in ("A", "ABC", "ABCDEF", "MY=A====", "MZXW0==="):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    b32decode(bad)

    def test_generate_secret_round_trip(self):
        secret = generate_secret()
        self.assertEqual(len(b32decode(secret)), 20)


if __name__ == "__main__":
    unittest.main()
