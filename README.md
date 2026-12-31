# powershell-script-linter-lite

Lint a PowerShell script for risky patterns: hardcoded passwords, plain-text secure strings, Invoke-Expression, Bypass execution policy and disabled Defender real-time protection, each with its line number and severity.

Sample input is included (sample-script.ps1).

## How to run

```sh
python3 main.py sample-script.ps1
```

## Example output

```
PowerShell script lint: sample-script.ps1, 8 lines
Line 2: HIGH - Hardcoded password in script
Line 3: HIGH - Plain-text password converted to a secure string
Line 4: HIGH - Avoid Invoke-Expression, it runs arbitrary code
Line 5: MEDIUM - Execution policy set to Bypass
Line 7: LOW - Write-Host output is not captured in logs, prefer Write-Output
Line 8: HIGH - Windows Defender real-time protection disabled
4 high, 1 medium, 1 low. 6 finding(s) in 8 lines.
```

Standard library only. Run the tests with `python3 -m unittest discover`.
