# Valorant detection evidence review

Reviewed 2026-12-17. Only public text and metadata were examined. No executable, cheat package, memory dump or suspected malware was acquired or executed.

## Admission result

No independently sample-validated, functioning Valorant cheat indicator was admitted in this review. File names, game labels in a downloader, and generic memory/driver capabilities cannot establish that a binary supplies working Valorant cheating functionality.

## Strongest candidate and its boundary

[Clubhouse AC's Phase.uno report](https://clubhouseac.com/research/phase-uno-cheat-suite) publishes complete hashes for a multi-game loader and supporting modules. It associates the loader with Valorant through game-window searches. The report explicitly states that only the FiveM-specific game payload was recovered. Therefore this source can support a publisher-reported multi-game loader attribution, but not a verified Valorant payload attribution or an execution verdict.

The loader hash published there is:

    bb7ed6a952c5738c786dd63a3fbe503ff2ecddc0d1ee6204c1cea504fd7982fc

This review has not independently analyzed those bytes. A local file hash match would establish identity against the published value, not which game was used.

## Rejected leads

- [Riot's Vanguard architecture update](https://www.riotgames.com/en/who-we-are/vanguard-on-demand) is primary material about cheat classes and layered protection. It supplies no public cheat-family SHA-256 feed.
- [Bitdefender's Valorant download warning](https://www.bitdefender.com/en-au/blog/hotforsecurity/valorant-cheats-free-skins-malware-scams) concerns malicious downloads advertised as gaming tools. Advertising is not evidence of a functioning cheat.
- [The original TeamSpeak/Qt sideloading investigation](https://github.com/drsyhshh/valoranthack-dll-sideloading-analysis) explicitly identifies its EXE hash as a clean installer and retracts earlier domain indicators. It was excluded from automatic Valorant-cheat attribution.
- [A second primary sideloading investigation](https://medium.com/@devmihaylov/a-valorant-cheat-that-was-never-a-cheat-signed-teamspeak-a-hidden-net-rat-fc88c3159b61) describes a fake cheat carrying a RAT/stealer. It is a malware case, not evidence of working Valorant cheating.
- [Hayden Thai's loader analysis](https://www.haydenthai.com/blog/loaders-and-yara-in-game-cheats) is about a different game and explicitly says its final cheat stage was not obtained.

## Validation required before stronger claims

A game-specific indicator needs an authorized, preserved sample; a reproducible static analysis or controlled execution record establishing its role; independent labeling; and comparison against benign files. An observed process or file can be correlated with that evidence, but a snapshot cannot prove use during a match.

No accuracy percentage or current Vanguard bypass coverage is supported by this review.
