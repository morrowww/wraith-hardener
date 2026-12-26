import unittest

from wraith_hardener import audit_http_headers, audit_sshd_config_text, compute_score


class TestWraithHardener(unittest.TestCase):
    def test_hardened_headers_score_100(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
        checks = audit_http_headers(headers)
        self.assertEqual(compute_score(checks), 100)

    def test_sshd_linter_flags_weak_defaults(self):
        checks = audit_sshd_config_text("PermitRootLogin yes\nPasswordAuthentication yes\n")
        statuses = {c.check_id: c.status for c in checks}
        self.assertEqual(statuses["WR-SSH-01"], "FAIL")
        self.assertEqual(statuses["WR-SSH-02"], "FAIL")


if __name__ == "__main__":
    unittest.main()
