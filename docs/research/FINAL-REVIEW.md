# Independent release review

Reviewed the v0.2 preview working tree on 2026-12-17 using Windows PowerShell 5.1.

## Correction made during review

Indicator loading previously appended unvalidated custom rows before validating the complete feed. A malformed custom row could then abort the shared analysis stage and suppress valid default-feed findings. The collector now validates each feed before merging any rows, records a failure for rejected feeds and continues with valid feeds. Test-FeedIsolation.ps1 exercises this through the real collector.

## Checks performed

All nine Test-*.ps1 suites passed:

- analysis behavior;
- snapshot comparison and case-insensitive path identity;
- driver metadata syntax, category, uniqueness and pinned provenance;
- real collector with benign Windows PE copied under a misleading extension;
- conservative false-positive rule regressions;
- rejected-feed isolation;
- typed indicator metadata routing;
- portable package rejection of unexpected/tampered content;
- HTML escaping, confidence, sources, coverage notices and CSP.

The end-to-end run observed 1,099 artifacts and inspected four budgeted files in approximately five seconds. Those counts measure this test run only. It used benign fixtures; it is not malicious sample validation.

The Windows GUI compiled. The distribution verifier accepted 15 declared file hashes. No personal scan report is included by the distribution build allowlist. Report hashes and package manifests are integrity checks, not proof of publisher authenticity.

## Evidence limits

- Two FiveM loader identities are attributed by their publisher source; BNQQ did not independently acquire or reverse engineer those binaries.
- The 20 vulnerable-driver identities are versioned metadata, not proof of exploitation or cheating.
- Synthetic rule-input regressions do not establish a population false-positive rate.
- There is no validated Valorant cheat corpus or detection-rate claim.
- This is a local snapshot collector; hidden kernel activity, DMA use, protected memory and deleted artifacts are outside its present coverage.
- File modification timestamps and scan timestamps are not execution history.
- The interface and report preserve collection errors and partial coverage; absence of findings does not certify a clean PC.

No remaining release blocker was observed for a clearly labelled preview with these boundaries.
