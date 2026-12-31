import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unittest
from main import lint_lines


class TestPowershellScriptLinterLite(unittest.TestCase):
    def test_hardcoded_password_is_high(self):
        findings = lint_lines(['$password = "P@ssw0rd123"'])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[0]["line"], 1)
        self.assertIn("Hardcoded password", findings[0]["message"])

    def test_password_keyword_case_insensitive(self):
        findings = lint_lines(["$PASSWORD = 'secret'"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")

    def test_plain_text_secure_string_is_high(self):
        findings = lint_lines(
            ['$s = ConvertTo-SecureString "x" -AsPlainText -Force'])
        self.assertEqual(len(findings), 1)
        self.assertIn("Plain-text password", findings[0]["message"])

    def test_invoke_expression_is_high(self):
        findings = lint_lines(["Invoke-Expression $command"])
        self.assertEqual(len(findings), 1)
        self.assertIn("Invoke-Expression", findings[0]["message"])

    def test_disable_realtime_monitoring_is_high(self):
        findings = lint_lines(
            ["Set-MpPreference -DisableRealtimeMonitoring $true"])
        self.assertEqual(len(findings), 1)
        self.assertIn("real-time protection disabled",
                      findings[0]["message"])

    def test_execution_policy_bypass_is_medium(self):
        findings = lint_lines(
            ["Set-ExecutionPolicy Bypass -Scope CurrentUser"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "MEDIUM")

    def test_write_host_is_low(self):
        findings = lint_lines(['Write-Host "done"'])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "LOW")

    def test_clean_script_has_no_findings(self):
        findings = lint_lines([
            "Get-Service | Where-Object { $_.Status -eq 'Running' }",
            "Write-Output 'Backup check complete'",
        ])
        self.assertEqual(findings, [])

    def test_comment_lines_are_skipped(self):
        findings = lint_lines([
            '# $password = "not real"',
            "# Invoke-Expression is bad",
        ])
        self.assertEqual(findings, [])

    def test_blank_lines_are_skipped(self):
        self.assertEqual(lint_lines(["", "   "]), [])

    def test_findings_carry_correct_line_numbers(self):
        findings = lint_lines([
            "Get-Service",
            '$password = "x"',
            "Write-Host 'hi'",
        ])
        self.assertEqual([(f["line"], f["severity"]) for f in findings],
                         [(2, "HIGH"), (3, "LOW")])

    def test_sample_script_has_all_severities(self):
        path = os.path.join(os.path.dirname(__file__),
                            "sample-script.ps1")
        with open(path, encoding="utf-8") as f:
            findings = lint_lines(f.read().splitlines())
        severities = [f["severity"] for f in findings]
        self.assertEqual(severities.count("HIGH"), 4)
        self.assertEqual(severities.count("MEDIUM"), 1)
        self.assertEqual(severities.count("LOW"), 1)
        self.assertEqual([f["line"] for f in findings],
                         [2, 3, 4, 5, 7, 8])


if __name__ == "__main__":
    unittest.main()
