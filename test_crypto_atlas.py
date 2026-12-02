import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from crypto_atlas import expiry_findings, inventory, main


NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def certificate(path, not_after):
    return {"path": path, "type": "certificate", "notAfter": not_after}


def report(*assets):
    return {"assets": list(assets)}


class ExpiryPolicyTests(unittest.TestCase):
    def test_reports_expired_and_unparseable_dates(self):
        result = expiry_findings(report(
            certificate("old.pem", "Dec 01 12:00:00 2026 GMT"),
            certificate("unknown.pem", "not-an-openssl-date"),
            {"path": "key.pub", "type": "public-key", "bits": 2048},
        ), 30, now=NOW)
        self.assertEqual([row["code"] for row in result["findings"]], ["certificate-expired", "expiry-unknown"])
        self.assertEqual(result["findings"][0]["daysRemaining"], -1)
        self.assertEqual(result["findings"][1]["daysRemaining"], None)
        self.assertEqual(result["evaluatedAt"], "2026-12-02T12:00:00Z")

    def test_inclusive_warning_boundary_and_day_rounding(self):
        result = expiry_findings(report(
            certificate("edge.pem", "Dec 12 12:00:00 2026 GMT"),
            certificate("outside.pem", "Dec 13 12:00:00 2026 GMT"),
        ), 10, now=NOW)
        self.assertEqual(result["findings"], [{
            "path": "edge.pem", "code": "certificate-expiring-soon",
            "severity": "warning", "daysRemaining": 10,
        }])

    def test_empty_window_flags_only_already_expired_certificates(self):
        result = expiry_findings(report(
            certificate("expired.pem", "Dec 02 11:59:59 2026 GMT"),
            certificate("later.pem", "Dec 02 12:00:01 2026 GMT"),
        ), 0, now=NOW)
        self.assertEqual([row["code"] for row in result["findings"]], ["certificate-expired"])

    def test_policy_rejects_bad_thresholds_and_naive_clocks(self):
        for days in (-1, 3651, True, 1.5):
            with self.subTest(days=days), self.assertRaises(ValueError):
                expiry_findings(report(), days, now=NOW)
        with self.assertRaises(ValueError):
            expiry_findings(report(), 1, now=datetime(2026, 12, 2))

    def test_inventory_ignores_unrelated_files_and_skips_private_material(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "cert.pem").write_text("PUBLIC CERTIFICATE")
            (root / "private.pem").write_text("-----BEGIN PRIVATE KEY-----\nDO NOT PRINT")
            (root / "notes.txt").write_text("not a key or certificate")
            row = certificate("cert.pem", "Dec 12 12:00:00 2026 GMT")
            with patch("crypto_atlas.shutil.which", return_value="/usr/bin/openssl"), \
                    patch("crypto_atlas.cert_record", return_value=row) as parse_cert:
                result = inventory(root)
            parse_cert.assert_called_once()
            self.assertEqual(result["assets"], [row])
            self.assertEqual(result["skippedPrivateKeyFiles"], 1)

    def test_cli_json_policy_gate_returns_two_for_any_finding(self):
        fixture = {"tool": "CRYPTO-ATLAS", "assets": [certificate("soon.pem", "Dec 12 12:00:00 2026 GMT")],
                   "summary": {"assets": 1, "expiredCertificates": 0, "skippedPrivateKeyFiles": 0}, "warnings": []}
        with tempfile.TemporaryDirectory() as temp, patch("crypto_atlas.inventory", return_value=fixture), \
                contextlib.redirect_stdout(io.StringIO()) as stdout:
            code = main([temp, "--json", "--warn-expiring-days", "10", "--fail-on-findings"], now=NOW)
        self.assertEqual(code, 2)
        output = json.loads(stdout.getvalue())
        self.assertEqual(output["expiryPolicy"]["findings"][0]["code"], "certificate-expiring-soon")

    def test_cli_without_gate_preserves_success_for_findings(self):
        fixture = {"tool": "CRYPTO-ATLAS", "assets": [certificate("soon.pem", "Dec 12 12:00:00 2026 GMT")],
                   "summary": {"assets": 1, "expiredCertificates": 0, "skippedPrivateKeyFiles": 0}, "warnings": []}
        with tempfile.TemporaryDirectory() as temp, patch("crypto_atlas.inventory", return_value=fixture), \
                contextlib.redirect_stdout(io.StringIO()):
            code = main([temp, "--warn-expiring-days", "10"], now=NOW)
        self.assertEqual(code, 0)

    def test_cli_requires_policy_for_failure_gate(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                main([temp, "--fail-on-findings"])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
