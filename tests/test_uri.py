import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from totp.uri import build_otpauth_uri, render_qr_ascii, save_qr_png


class TestURIAndQR(unittest.TestCase):
    def test_build_default_otpauth_uri(self):
        uri = build_otpauth_uri(
            secret="jbsw y3dp ehpk 3pxp====",
            account_name="alice@example.com",
            issuer="My First App",
        )
        parsed = urlparse(uri)
        self.assertEqual(parsed.scheme, "otpauth")
        self.assertEqual(parsed.netloc, "totp")
        self.assertEqual(parsed.path, "/My%20First%20App:alice%40example.com")

        params = parse_qs(parsed.query)
        self.assertEqual(params["secret"], ["JBSWY3DPEHPK3PXP"])
        self.assertEqual(params["issuer"], ["My First App"])
        self.assertNotIn("algorithm", params)
        self.assertNotIn("digits", params)
        self.assertNotIn("period", params)

    def test_build_custom_parameters_uri(self):
        uri = build_otpauth_uri(
            secret=b"12345678901234567890",
            account_name="bob",
            algorithm="sha256",
            digits=8,
            period=60,
        )
        parsed = urlparse(uri)
        self.assertEqual(parsed.path, "/bob")
        params = parse_qs(parsed.query)
        self.assertEqual(params["secret"], ["GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"])
        self.assertEqual(params["algorithm"], ["SHA256"])
        self.assertEqual(params["digits"], ["8"])
        self.assertEqual(params["period"], ["60"])

    def test_invalid_uri_inputs(self):
        with self.assertRaises(ValueError):
            build_otpauth_uri("JBSWY3DPEHPK3PXP", "")
        with self.assertRaises(ValueError):
            build_otpauth_uri("JBSWY3DPEHPK3PXP", "alice", issuer="Bad:Issuer")
        with self.assertRaises(ValueError):
            build_otpauth_uri("", "alice")

    def test_render_qr_ascii_and_save_png(self):
        uri = build_otpauth_uri("JBSWY3DPEHPK3PXP", "alice@example.com", issuer="Demo")
        ascii_qr = render_qr_ascii(uri)
        self.assertGreater(len(ascii_qr.splitlines()), 10)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "test_qr.png"
            saved = save_qr_png(uri, out_file)
            self.assertTrue(saved.exists())
            # PNG files always start with the 8-byte PNG magic header.
            self.assertEqual(saved.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()
