# Validate against actual files

Test-BnqqCorpus.ps1 evaluates authorized local samples without executing them. It is a validation tool for an analyst who already has independently labelled files. BNQQ does not include cheat binaries in a release.

Create a JSON manifest containing a samples array. Each entry must specify:

- path: literal absolute local file path.
- sha256: expected full SHA-256 from a reference independent of this scan.
- label: benign or cheat.
- game: FiveM, Valorant or none.
- source: provenance of the sample and its label.
- expected_rule_ids: explicit CHEAT rule IDs for cheat-labelled samples; empty for benign samples.

Run:

    .\Test-BnqqCorpus.ps1 -ManifestPath C:\AuthorizedCorpus\manifest.json -OutputPath C:\PrivateResults\validation.json -CommunityCheatIndicators -CommunityMultigameIndicators

The validator hashes each actual file, requires matching stable collector evidence, then hashes it again before evaluation. Missing files, changed identities, duplicate identities, incomplete analysis and uninspected files are excluded from the evaluated denominator. Contradictory labels for the same identity cause an error.

Generic heuristics, vulnerable-driver identities and filenames do not count as cheat-positive detections. A game with no evaluated samples is not_evaluated. Expected rules are operator assertions; matching an expected publisher-reported rule does not independently validate its attribution or prove the software works against a game.

The optional ScanReport input supports reproducible evaluation of previously collected evidence; its digest is recorded, but it is trusted input and is not cryptographically authenticated by BNQQ. An offline JSON fixture cannot replace actual matching files.

## Current evidence boundary

No real cheat binary has been independently acquired and evaluated by BNQQ. FiveM source hashes remain publisher-reported. The multi-game source describes a recovered FiveM payload but does not provide an independently verified Valorant payload. Consequently the project has no measured real-cheat recall or real-world false-positive rate.

The automated corpus tests use harmless files with explicit fixture labels. The live benign run tests inspection and negative classification only; it is not a positive cheat validation.
