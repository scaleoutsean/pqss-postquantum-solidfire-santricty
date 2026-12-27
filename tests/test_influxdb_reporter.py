import unittest
from unittest.mock import Mock, patch

import requests

from cert_monitor import InfluxDBReporter


class InfluxDBReporterTests(unittest.TestCase):
    def setUp(self):
        self.reporter = InfluxDBReporter(
            "https://influx.example.test:8181/", "test-token", "certificates",
            ca_cert="/etc/pqss/certs/influx-ca.crt",
        )

    def test_native_write_uses_bearer_database_and_explicit_ca(self):
        metrics = [
            {
                "check_success": True, "hostname": "proxy, a=1",
                "subject_cn": 'Example "Storage", Inc.=CA\\root',
            },
            {"check_success": False, "hostname": "other", "error": 'TLS "failure"'},
        ]
        with patch("cert_monitor.requests.post", return_value=Mock(status_code=204)) as post:
            self.assertTrue(self.reporter.send_metrics(metrics))
        args, kwargs = post.call_args
        self.assertEqual(args, ("https://influx.example.test:8181/api/v3/write_lp",))
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-token")
        self.assertEqual(kwargs["params"], {
            "db": "certificates", "precision": "second", "accept_partial": "false",
        })
        self.assertEqual(kwargs["verify"], "/etc/pqss/certs/influx-ca.crt")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertIn(r"hostname=proxy\,\ a\=1", kwargs["data"])
        self.assertIn(r'subject_cn="Example \"Storage\", Inc.=CA\\root"', kwargs["data"])
        self.assertIn(r'error="TLS \"failure\""', kwargs["data"])
        self.assertEqual(len(kwargs["data"].splitlines()), 2)

    def test_tls_auth_write_and_ca_file_failures_are_logged_without_retry(self):
        for error in (
            requests.exceptions.SSLError("untrusted certificate"),
            requests.HTTPError("401 Unauthorized"),
            requests.HTTPError("400 rejected batch"),
            OSError("missing CA file"),
        ):
            with self.subTest(error=type(error).__name__):
                with patch("cert_monitor.requests.post", side_effect=error) as post:
                    with self.assertLogs("cert_monitor", level="ERROR"):
                        self.assertFalse(self.reporter.send_metrics([{"check_success": False}]))
                    post.assert_called_once()

    def test_redirect_is_not_reported_as_success_and_empty_batch_is_not_sent(self):
        with patch("cert_monitor.requests.post", return_value=Mock(status_code=302)) as post:
            with self.assertLogs("cert_monitor", level="ERROR"):
                self.assertFalse(self.reporter.send_metrics([{"check_success": False}]))
            post.assert_called_once()
        with patch("cert_monitor.requests.post") as post:
            with self.assertLogs("cert_monitor", level="WARNING"):
                self.assertFalse(self.reporter.send_metrics([]))
            post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
