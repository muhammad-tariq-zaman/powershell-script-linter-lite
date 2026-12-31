"""Lint a PowerShell script for risky patterns.

Usage: python3 main.py sample-script.ps1
Each line is checked against a list of risky patterns:
- a hardcoded password (HIGH);
- ConvertTo-SecureString with -AsPlainText (HIGH);
- Invoke-Expression, which runs arbitrary code (HIGH);
- Set-MpPreference disabling Defender real-time protection (HIGH);
- Set-ExecutionPolicy Bypass (MEDIUM);
- Write-Host, whose output is not captured in logs (LOW).
Full-line comments and blank lines are skipped. Findings are
listed with line numbers, most severe first within a line, and a
summary of high, medium and low findings is printed at the end.
"""
import argparse
import os
import re
import sys

PATTERNS = [
    ("HIGH", re.compile(r"(?i)\b(password|passwd|pwd)\s*=\s*[\"']"),
     "Hardcoded password in script"),
    ("HIGH", re.compile(r"(?i)ConvertTo-SecureString\b.*-AsPlainText\b"),
     "Plain-text password converted to a secure string"),
    ("HIGH", re.compile(r"(?i)\bInvoke-Expression\b"),
     "Avoid Invoke-Expression, it runs arbitrary code"),
    ("HIGH", re.compile(r"(?i)Set-MpPreference\b.*-DisableRealtimeMonitoring\b"),
     "Windows Defender real-time protection disabled"),
    ("MEDIUM", re.compile(r"(?i)Set-ExecutionPolicy\b.*\bBypass\b"),
     "Execution policy set to Bypass"),
    ("LOW", re.compile(r"(?i)\bWrite-Host\b"),
     "Write-Host output is not captured in logs, prefer Write-Output"),
]

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def lint_lines(lines):
    findings = []
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for severity, pattern, message in PATTERNS:
            if pattern.search(line):
                findings.append({
                    "line": number,
                    "severity": severity,
                    "message": message,
                })
    findings.sort(key=lambda f: (f["line"], SEVERITY_ORDER[f["severity"]]))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="PowerShell script file")
    args = parser.parse_args(argv)
    with open(args.path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    findings = lint_lines(lines)
    name = os.path.basename(args.path)
    print(f"PowerShell script lint: {name}, {len(lines)} lines")
    for finding in findings:
        print(f"Line {finding['line']}: {finding['severity']} - "
              f"{finding['message']}")
    counts = {v: sum(1 for f in findings if f["severity"] == v)
              for v in ("HIGH", "MEDIUM", "LOW")}
    print(f"{counts['HIGH']} high, {counts['MEDIUM']} medium, "
          f"{counts['LOW']} low. {len(findings)} finding(s) in "
          f"{len(lines)} lines.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
