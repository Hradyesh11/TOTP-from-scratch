import unittest

from totp.totp import generate_totp, seconds_remaining, time_step, verify_totp


class TestTOTP(unittest.TestCase):
    # Base32 encoding of b"12345678901234567890"
    SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    def test_time_step_and_seconds_remaining(self):
        self.assertEqual(time_step(timestamp=0), 0)
        self.assertEqual(time_step(timestamp=29), 0)
        self.assertEqual(time_step(timestamp=30), 1)
        self.assertEqual(time_step(timestamp=59), 1)

        self.assertEqual(seconds_remaining(timestamp=0), 30)
        self.assertEqual(seconds_remaining(timestamp=29), 1)
        self.assertEqual(seconds_remaining(timestamp=30), 30)

    def test_generate_totp_accepts_base32_and_raw_bytes(self):
        code_from_b32 = generate_totp(self.SECRET_B32, timestamp=59)
        code_from_bytes = generate_totp(b"12345678901234567890", timestamp=59)
        self.assertEqual(code_from_b32, code_from_bytes)
        self.assertEqual(len(code_from_b32), 6)

    def test_verify_totp_exact_and_drift_window(self):
        # At t=30 (step 1), generate codes for step 0 (t=0), step 1 (t=30), step 2 (t=60).
        prev_code = generate_totp(self.SECRET_B32, timestamp=0)
        curr_code = generate_totp(self.SECRET_B32, timestamp=30)
        next_code = generate_totp(self.SECRET_B32, timestamp=60)
        far_code = generate_totp(self.SECRET_B32, timestamp=90)

        self.assertTrue(verify_totp(self.SECRET_B32, curr_code, timestamp=35, window=0))
        self.assertFalse(verify_totp(self.SECRET_B32, prev_code, timestamp=35, window=0))

        # Default window=1 allows +/- 1 step (30s behind or ahead).
        self.assertTrue(verify_totp(self.SECRET_B32, prev_code, timestamp=35, window=1))
        self.assertTrue(verify_totp(self.SECRET_B32, next_code, timestamp=35, window=1))
        self.assertFalse(verify_totp(self.SECRET_B32, far_code, timestamp=35, window=1))

    def test_verify_totp_rejects_malformed_codes(self):
        self.assertFalse(verify_totp(self.SECRET_B32, "12345", timestamp=35))
        self.assertFalse(verify_totp(self.SECRET_B32, "abcdef", timestamp=35))

    def test_invalid_parameters(self):
        with self.assertRaises(ValueError):
            generate_totp("", timestamp=10)
        with self.assertRaises(ValueError):
            verify_totp("", "123456", timestamp=10)
        with self.assertRaises(ValueError):
            time_step(timestamp=10, period=0)
        with self.assertRaises(ValueError):
            time_step(timestamp=-0.5, t0=0)
        with self.assertRaises(ValueError):
            time_step(timestamp=5, t0=10)
        with self.assertRaises(ValueError):
            verify_totp(self.SECRET_B32, "123456", window=-1)


if __name__ == "__main__":
    unittest.main()
