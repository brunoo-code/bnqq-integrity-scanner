# Windows benign controls

Run tests/Test-BenignWindowsCorpus.ps1 -Live for a read-only negative-control scan. Without -Live, the test skips to avoid collecting host inventories during an ordinary offline regression run.

The test selects five existing Windows-bundled files whose Authenticode status is Valid, records their actual SHA-256 and signer, and invokes the corpus validator with both optional source-reported cheat feeds enabled. It requires all five identities to be inspected and evaluated, zero CHEAT.* positives, and both game-specific corpora to remain not_evaluated.

This is a small local control set, not a representative benign software corpus. A valid signature is selection evidence, not proof that every signed binary is harmless. Generic heuristics and vulnerable-driver findings remain separate from cheat-positive decisions.

Baselines, manifests, scan inventories and evaluation output stay under %LOCALAPPDATA%\BNQQ\Trace\benign-controls\<run-id>. No reports or machine-specific hashes are committed. The test never executes a sample and retains its evidence locally for review.

## Observed run

On 2026-12-17, Windows PowerShell 5.1 evaluated five real Windows files: cmd.exe, powershell.exe, kernel32.dll, advapi32.dll and user32.dll. All five had Valid Authenticode baseline status and stable matching SHA-256 evidence. The collector observed 1,098 artifacts, inspected the five chosen files and produced no findings. The corpus validator counted five true negatives under the operator-specified benign labels and zero CHEAT-rule positives; FiveM and Valorant positive corpora remained not_evaluated.

This result describes only that local five-file control set. It does not validate cheat recall or predict behavior for arbitrary signed software.
