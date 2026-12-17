# Cheat-related source review

Reviewed 2026-12-17. Research used public report text only. No executable or malware sample was downloaded, submitted or run.

## FiveM: reported loader hashes

[Clubhouse AC's Susano analysis](https://clubhouseac.com/research/susano-setup-exe) identifies two full SHA-256 values for builds it describes as FiveM cheat loaders:

| Reported file | SHA-256 |
| --- | --- |
| Setup.exe | 65922561c8304fadf5d01c50ca7375f9b2b8afbd2aebac4202657b930d214558 |
| Setup_1.exe | 4c43f0b310b960623002a60d53f5462fc8595b95c0004adae3118f5edfecea8f |

These are included only in the optional community-cheat-indicators.json feed. Provenance is publisher-reported and source-text-checked, not independently sample-verified. The report also lists truncated hashes; those were excluded. File identity alone cannot establish that a player executed the file, interacted with FiveM or cheated during a match. Hash matches cover those exact bytes only. This source does not provide a measured detection rate or independent validation for BNQQ.

## Valorant: no validated functional-cheat hash found

[Bitdefender's December 2026 article](https://www.bitdefender.com/en-us/blog/hotforsecurity/valorant-cheats-free-skins-malware-scams) discusses fake Valorant cheats and other gaming downloads carrying malware. It does not supply full SHA-256 values or establish that the advertised cheat actually works. No automatic Valorant-cheat IOC was derived from this article.

[Invokere's NWHStealer investigation](https://invokere.com/posts/2026/11/from-game-cheats-to-nwhstealer-following-a-rust-loader-infection-chain/) links a downloader to both FiveM and Valorant lure repositories. It describes a malware distribution chain, not verified cheating functionality. A malware match must retain that distinction.

## Admission rules

- Require full cryptographic hash, exact source URL, label and provenance.
- Keep attribution confidence separate from the certainty of hash equality.
- Never infer game use from a filename, a download theme or a software vendor.
- Keep uncorroborated community claims opt-in.
- Require an isolated, consented sample validation process and a benign comparison corpus before advertising game-specific detection accuracy.
