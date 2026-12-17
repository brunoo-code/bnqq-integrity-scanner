# Sourced vulnerable-driver identities

config/driver-indicators.json contains twenty exact SHA-256 identities from the LOLDrivers catalog. Selected records were marked Verified: TRUE and categorized vulnerable driver by upstream.

The source was pinned to commit 1c30dbea02b2ab130f4d80740a1a8eb78690adc9, retrieved on 2026-12-17:

https://raw.githubusercontent.com/magicsword-io/LOLDrivers/1c30dbea02b2ab130f4d80740a1a8eb78690adc9/loldrivers.io/content/api/drivers.json

SHA-256 of the UTF-8 source text: bfb5b2de8610d107dbff6819fd761317d7dce19dac73acc68a6947345905f00f.

Every indicator includes its pinned YAML record, source record ID, upstream category, references and caveat. Up to two sample hashes per verified record were selected from a small family subset and capped at twenty. Names are labels; matching uses exact hash.

The full catalog is broader. A non-match does not clear a driver, and the snapshot ages. Hashes may identify legitimately installed vulnerable software. Identity does not establish loading, exploitation or cheating.

## Validation

tests/Test-DriverIndicators.ps1 verifies syntax, uniqueness, typed meaning, verified upstream category, source pinning and caveats. The -VerifyUpstream switch retrieves metadata only, verifies the source digest and independently checks each hash against its pinned YAML record.

No driver binaries were downloaded or executed. This validates metadata provenance; it does not claim BNQQ independently reverse engineered or exploited these binaries.

## Attribution

Derived metadata: LOLDrivers contributors / MagicSword.

https://github.com/magicsword-io/LOLDrivers

The upstream Apache License 2.0 is reproduced at licenses/LOLDrivers-Apache-2.0.txt. This curated subset adds BNQQ provenance and interpretation fields. ResearchEvidence and filename hunting names were not imported as active indicators.

Microsoft documents vulnerable signed-driver protections:

https://learn.microsoft.com/en-us/windows/security/operating-system-security/driver-security/malicious-and-vulnerable-driver-blocklists
