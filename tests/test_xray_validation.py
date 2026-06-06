# tests/test_xray_validation.py
import unittest

from xray_validation import is_success_http_code


class XrayValidationTests(unittest.TestCase):
    def test_accepts_generate_204_success_code(self):
        self.assertTrue(is_success_http_code("204"))

    def test_strips_whitespace_before_comparison(self):
        self.assertTrue(is_success_http_code(" 204\r\n"))

    def test_rejects_non_204_codes(self):
        self.assertFalse(is_success_http_code("000"))
        self.assertFalse(is_success_http_code("200"))


if __name__ == "__main__":
    unittest.main()
