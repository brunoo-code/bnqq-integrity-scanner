# BNQQ Trace v0.2 preview

## Delivered

- Twenty vulnerable-driver file hashes from a pinned LOLDrivers snapshot, checked against the original metadata and individual records.
- Two optional publisher-reported FiveM Susano loader hashes. Source text checked; malicious binary samples were not acquired or independently validated.
- Typed findings distinguish exact file identity, third-party attribution, vulnerable-driver presence and directly observed artifact state.
- Per-file progress, UTC file/inspection timestamps and invalidated evidence when a file changes during inspection.
- Feed identity, counts, failures and SHA-256 recorded in local evidence.
- UI switches for deep collection and optional publisher-reported detections.
- HTML confidence, feed coverage and bounded inspection timeline.
- Comparison between two reports with input hashes and explicit observation limitations.
- Portable distribution manifest and package verification.

## Validation boundaries

Regression tests exercise detection decisions and benign edge cases. Real end-to-end verification uses a benign Windows executable renamed with a misleading extension; it is not a real-cheat sample test. No binary cheat accuracy rate is advertised.

No validated functioning Valorant cheat sample was obtained. No DMA detector, kernel-memory detector, remote operator session, deleted-file recovery or guaranteed clean-machine verdict is included. Signed-driver inventory and sourced hashes provide useful evidence, but cannot establish the absence of a concealed kernel component.

## Next validation gate

Obtain a legally authorized, versioned reference corpus in an isolated analysis system; document sample provenance, independent labels and benign controls before adding game-specific accuracy claims. Unknown cheat packages must not be executed on an operator's everyday PC.
