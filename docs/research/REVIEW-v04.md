# v0.4 independent release review

Reviewed 2026-12-17.

## Observed Windows guest validation

The private installation record reports successful application of Windows 11 Enterprise LTSC Evaluation and successful guest start, with no installation error. The actual ISO SHA-256 matches the reviewed value documented in OFFICIAL-MEDIA.md. The download origin is Microsoft; the corroborating expected-checksum source is distinguished from a first-party checksum.

The private static-validation record reports:

| Check | Observed result |
|---|---|
| Guest setup image state | IMAGE_STATE_COMPLETE |
| Historical source identities inspected | Three: two Valorant Python sources and one game-specific FiveM C++ source |
| Exact source-identity findings | Three |
| Total selected files inspected | Five |
| Benign negative controls | Two |
| Cheat/source-identity positives on controls | Zero |
| Source execution | Not performed |
| Guest RDP and resource redirection | Disabled |
| Guest firewall | Enabled |
| Temporary answer-file secrets | Reported removed |
| Patch status | Not verified offline |
| Suspicious binary admission | Blocked |

These observations were read from actual run reports, not fabricated test metadata. The source bytes were compared with pinned public identities before and after transfer; they were stored as text and not compiled or executed. The exported reports remain private. No host account paths, VM identifiers, credentials or private report contents are reproduced here.

## Regression and source review

All sixteen default test-script invocations completed successfully in Windows PowerShell 5.1. Fifteen executed their checks; the opt-in live benign Windows corpus script correctly reported skipped without -Live. The separate real guest validation above is not that skipped test.

Relevant executed checks include 19 false-positive regressions, 28 Valorant-source identity checks, 13 FiveM-source identity checks, 13 read-only deployment-boundary cases, 13 corpus checks and the live benign end-to-end collector test. Package and HTML report tests passed. Script parsing and git diff whitespace checks passed.

The deployment guard checks exact target identity, powered-off state, dedicated blank non-system VHDX and absence of network/passthrough integration before disk preparation. BCDBoot is directed to the isolated EFI partition. Static acquisition bounds source size, checks pinned repository and license provenance, verifies hashes and transfers source text without executing it.

The new identities remain ARTIFACT findings rather than CHEAT findings. Their possession does not establish current game compatibility or use in a match, and corpus logic does not count them as functioning-cheat positives.

## Release boundary

No fatal blocker was found for an accurately described preview. This is real validation of historical source-file identification in an offline Windows guest, not validation of current compiled Valorant/FiveM cheats, hidden kernel components or DMA hardware. The commercial-loader hashes retain their earlier publisher-reported confidence. The small benign corpus does not establish a population false-positive rate.
