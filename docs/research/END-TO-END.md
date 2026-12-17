# End-to-end collector verification

Run:

    powershell.exe -NoProfile -File tests/Test-EndToEnd.ps1

Windows PowerShell 5.1 run on 2026-12-17: 12 assertions passed; 1,103 artifacts observed, four files inspected, approximately 7.5 seconds. Counts vary by PC and activity.

The test copies the local Windows Notepad executable to a unique temporary directory under a JPG extension. It adds ordinary text under DAT and a custom indicator containing the SHA-256 of that benign copied file, explicitly labelled as a benign test fixture. No cheat or malicious executable is downloaded or executed.

The real collector must preserve the actual copied-file SHA-256 and PE evidence, emit the camouflage finding, leave the ordinary text unflagged by that rule, route the benign custom indicator, load all three requested feeds, and persist JSON plus HTML with successful analysis coverage. The test confirms file-inspection stability.

The test validates the file-reading, correlation and reporting pipeline. It does not validate a cheat family, execution history, memory injection or a detection rate against malicious samples. Signature checks are deliberately skipped for this bounded test. Native Windows artifacts may be enumerated, but reports and temporary fixtures are removed from the validated test directory afterward; no personal inventory is committed or uploaded.
