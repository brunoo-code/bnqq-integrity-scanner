# BNQQ Trace

Windows evidence collection for authorized screenshare review. Built by Bnqq.

The v0.3.1 maintenance release adds persistent scan counters and source-only isolation tooling. See docs/isolation/PROVISIONING.md for the actual preparation state and docs/isolation/SAMPLE-ACCESS.md for sample acquisition requirements. Isolated guest installation and independent cheat sample validation remain incomplete.

**Current release: v0.3 preview.** The collector runs on Windows and exports JSON plus an HTML evidence report. It includes 20 exact vulnerable-driver hashes, two optional publisher-reported FiveM hashes and one optional source-reported multi-game recovered-module hash. These cheat-related binaries have not been independently acquired or validated by BNQQ. There are no validated functioning Valorant payload signatures, memory injection detection, DMA detection, deleted-file recovery or remote live sessions.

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

The default driver feed is in config/driver-indicators.json; its source revision and limitations are recorded. Optional publisher-reported FiveM attribution is in config/community-cheat-indicators.json. Enable it explicitly in the UI or with -CommunityCheatIndicators. The report distinguishes its source confidence from file identity and observed process/driver state. Add custom hashes with source, label and type to config/indicators.json. Never use synthetic test hashes as real detections.

The separate -CommunityMultigameIndicators source attributes a Phase.uno module to a publisher report. Only a FiveM-specific payload was recovered in that report; functioning Valorant coverage is unverified. The file hash cannot detect a memory-only module. See docs/research/VALORANT-VALIDATION-v03.md.

For an authorized, independently labelled local corpus, Test-BnqqCorpus.ps1 verifies actual sample identity before producing evaluation counts. Empty game corpora remain not_evaluated. See docs/CORPUS-VALIDATION.md. Existing automated tests are not a real-cheat validation corpus.

## CLI

    .\Scan-BnqqIntegrity.ps1 -ScanPath 'C:\AuthorizedFolder' -MaxFiles 300
    .\Scan-BnqqIntegrity.ps1 -Deep -FileBudgetSeconds 120
    .\Scan-BnqqIntegrity.ps1 -CommunityCheatIndicators -ScanPath 'C:\AuthorizedFolder'
    .\Render-BnqqReport.ps1 -InputPath .\reports\scan.json
    .\Compare-BnqqReports.ps1 -Before .\before.json -After .\after.json -OutputPath .\changes.json

Comparison reports distinguish changed file hashes from paths newly observed or no longer observed. Missing observations can reflect collection budgets; they do not establish deletion.

The scan has explicit budgets. A short scan may leave many files unchecked. Signing checks can use Windows certificate trust services; there is no BNQQ upload endpoint. Command lines, browser history, account tokens and process memory dumps are not collected.

## Build and verify

    powershell.exe -NoProfile -File .\Build-BnqqTrace.ps1
    Get-ChildItem .\tests\Test-*.ps1 | ForEach-Object { & $_.FullName }

Build uses the .NET Framework C# compiler included with Windows. Source is available for review. The portable EXE is not Authenticode signed. Review local reports before sharing; paths and names can identify a person.

## Product reference and boundaries

Echo publicly describes screenshare reports, execution history and custom detections. That public workflow informs this product's evidence presentation; no proprietary scanner engine or signature database has been copied. https://echo.ac/

Microsoft documents catalog signatures and vulnerable signed-driver abuse:

- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/driver-security/malicious-and-vulnerable-driver-blocklists

An installed peripheral app, a missing signature, disabled service or unusual filename alone cannot establish cheating. A privileged attacker may hide evidence from a local collector. This release provides reviewable observations, not a certification that a PC is clean.
