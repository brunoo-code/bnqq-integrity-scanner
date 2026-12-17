# Public artifact availability review

Reviewed 2026-12-17. No executable/archive was downloaded, no cheat was run and no operator service or C2 was contacted.

## Exact FiveM binaries

Exact public searches for the two Susano hashes and the Phase loader hash continued to resolve to Clubhouse AC's own research. No independently hosted, research-authorized raw sample route for these exact byte identities was verified.

- https://clubhouseac.com/research/susano-setup-exe
- https://clubhouseac.com/research/phase-uno-cheat-suite

Those reports remain source attribution, not independent acquisition or functional validation.

## Author-published historical Valorant artifacts

Two public source artifacts provide a legitimate static validation route. Both repositories describe Valorant automation themselves and publish an explicit license. This supports author-attributed source identity, not current game efficacy.

| Author repository | Pinned commit | File | License | Raw bytes SHA-256 |
| --- | --- | --- | --- | --- |
| https://github.com/seawalrus/valorant-cheat | c0c22ad95d86e65df15e3aa9c3bb15a5f5b35786 | main.py, 982 bytes | Unlicense | d1e09df2719b8ec09336c5ae71bbac7de11800b92a6af52f549768a6e993d6a5 |
| https://github.com/R3nzTheCodeGOD/Valorant-External-Cheat | 11885b872c7cad5904de572691472a76e0cd6488 | main.py, 7135 bytes | MIT | 22640f78afd639087f10728b222a7ad0a9cdecd9f02e06ea9bba5c2cc9d4c084 |

Commit and license metadata were checked through GitHub's API. Exact raw HTTP response bytes were hashed in memory; they were not written as runnable source on the host or executed. Pinned raw URLs and license references are recorded in config/author-source-indicators.json.

The first repository calls itself a proof of concept and warns about its own unreliable behavior. The second was archived in 2021 and labels the tool detected. Neither supports a claim that it works against today's Valorant or that BNQQ detects modern private cheats.

The second author also exposes historical compiled release assets. They were not downloaded or admitted as verified compiled samples; a public asset does not independently prove that its executable corresponds to the reviewed source.

## Rejected shortcuts

- Third-party repositories claiming to be official Vanguard source were not accepted as Riot publications.
- Malware merely advertised as a Valorant cheat was not relabelled as a functioning cheat.
- Truncated hashes and arbitrary filenames were not accepted as binary identity.
- No source artifact was built, launched, repaired or used against a live game.

After the guest boundary is ready, retrieving only the pinned source files and confirming these exact hashes can validate static file identification. Positive static identification must remain separate from runtime cheating claims and population accuracy.
