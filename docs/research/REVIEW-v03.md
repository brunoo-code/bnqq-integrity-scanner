# Independent release review: v0.3 preview

Reviewed 2026-12-17. The corpus tool requires an existing literal local file with a matching SHA-256, stable matching scan evidence and a final rehash before including a sample in metrics. A JSON record without its matching file is excluded.

## Corrected during review

A manifest could label a file as Valorant and list the shipped FiveM-only or unverified multigame rule as its expected detection. The tool would then count agreement with that manifest as a true positive. Those incompatible combinations are now invalid and excluded from metrics. Four regression assertions cover this boundary.

## Checks completed

All eleven Test-*.ps1 suites passed in Windows PowerShell 5.1. This includes 13 corpus checks, 19 false-positive regression checks, 12 multigame attribution checks and the existing indicator, report, package and collector tests. Build succeeded; package verification checked 20 file digests.

The live benign end-to-end test inspected four files and confirmed disguised PE detection without flagging an ordinary text DAT as executable. Its corpus used benign fixtures only. No malicious binary was downloaded, reconstructed or executed during this review.

## Evidence limits

- Existing FiveM identifiers remain publisher-reported; independent sample acquisition and corroboration have not been established.
- Phase.uno metadata describes a publisher-recovered module. Its exact disk hash does not detect memory-only hosting, and the source did not recover a Valorant-specific payload.
- Corpus labels remain operator assertions. Supplied scan reports are trusted inputs with recorded digests, not authenticated ground truth.
- Empty or unavailable game corpora are not_evaluated. Rule agreement does not establish game compatibility or cheating in a match.
- There is no validated functioning Valorant cheat sample or measured real-world detection/false-positive rate in this release.

No blocker remains for an accurately described preview release.
