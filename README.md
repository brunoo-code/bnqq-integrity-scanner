# BNQQ Trace

Windows evidence collection for authorized screenshare review. Built by Bnqq.

**Current release: preview.** The collector runs on Windows and exports JSON plus an HTML evidence report. It does not yet include validated FiveM/Valorant cheat signatures, memory injection detection, DMA detection, deleted-file recovery or remote live sessions.

## Run

Download the portable release ZIP, extract the entire folder and open **BNQQ-Trace.exe**. Confirm that you have permission to inspect the PC, optionally choose a folder, then start the scan. Each collector reports progress. Open the reports folder when it finishes and review the HTML findings and coverage table.

The EXE is a compiled Windows interface around the supplied inspectable PowerShell collector. Keep its scripts and config folder beside it. Reports are local under %LOCALAPPDATA%\BNQQ\Trace\reports. Elevation can improve visibility but is not requested automatically. A limited-access scan reports its gaps.

## What it can report today

| Evidence | Interpretation |
| --- | --- |
| Exact SHA-256 match with a sourced indicator | The observed file matches that indicator. It does not prove execution. |
| Authenticode HashMismatch | Signature digest does not match the file. Requires investigation. |
| Valid PE headers under a misleading extension | Executable content under a nonstandard extension; legitimate software also does this. |
| Running driver with invalid signature status | Review driver provenance and catalog trust; no verdict based on its name. |
| Unsigned profile executable plus persistence | Correlated triage signal, with a false-positive caveat. |

Processes, drivers, services, autoruns, task actions, selected folder files and optional game modules provide artifact context. Secure Boot, TPM, Device Guard and optional Code Integrity events provide platform context. Collector failures, timeouts and file budgets remain visible.

No cheat indicators ship by default. Add only independently verified hashes with source, label and type to config/indicators.json. Do not use synthetic test hashes as real detections.

## CLI

    .\Scan-BnqqIntegrity.ps1 -ScanPath 'C:\AuthorizedFolder' -MaxFiles 300
    .\Scan-BnqqIntegrity.ps1 -Deep -FileBudgetSeconds 120
    .\Render-BnqqReport.ps1 -InputPath .\reports\scan.json

The scan has explicit budgets. A short scan may leave many files unchecked. Signing checks can use Windows certificate trust services; there is no BNQQ upload endpoint. Command lines, browser history, account tokens and process memory dumps are not collected.

## Build and verify

    powershell.exe -NoProfile -File .\Build-BnqqTrace.ps1
    powershell.exe -NoProfile -File .\tests\Test-Analysis.ps1

Build uses the .NET Framework C# compiler included with Windows. Source is available for review. The portable EXE is not Authenticode signed. Review local reports before sharing; paths and names can identify a person.

## Product reference and boundaries

Echo publicly describes screenshare reports, execution history and custom detections. That public workflow informs this product's evidence presentation; no proprietary scanner engine or signature database has been copied. https://echo.ac/

Microsoft documents catalog signatures and vulnerable signed-driver abuse:

- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/driver-security/malicious-and-vulnerable-driver-blocklists

An installed peripheral app, a missing signature, disabled service or unusual filename alone cannot establish cheating. A privileged attacker may hide evidence from a local collector. This release provides reviewable observations, not a certification that a PC is clean.
