# FiveM attribution review

Reviewed 2026-12-17. Public metadata only; no executable samples acquired or run.

## Existing feed

The two hashes in config/community-cheat-indicators.json were searched individually, then again with the source domain excluded:

- 65922561c8304fadf5d01c50ca7375f9b2b8afbd2aebac4202657b930d214558
- 4c43f0b310b960623002a60d53f5462fc8595b95c0004adae3118f5edfecea8f

The public search returned the [original Clubhouse AC analysis](https://clubhouseac.com/research/susano-setup-exe) and its [research index](https://clubhouseac.com/research). Both belong to one publisher. The report labels the files as FiveM loaders. No independent attribution was found by exact-hash public search excluding that domain. Exact-hash queries restricted to GitHub and VirusTotal also returned no indexed corroboration.

This result means **corroboration was not found**, not that another report or sample cannot exist. Search indexing is incomplete. An unavailable or unindexed reputation page is neither a clean result nor maliciousness confirmation.

## Validation state

| Layer | Result |
| --- | --- |
| Full hash syntax | Valid SHA-256 strings |
| Original report text | Values and attribution checked |
| Independent publisher corroboration | Not found |
| BNQQ binary acquisition/static analysis | Not performed |
| Controlled execution showing game manipulation | Not performed |
| Measured false-positive rate | Not available |

The feed remains optional with publisher_reported confidence. No accuracy or independent sample-verification claim is justified. Technical detail in a publisher's report alone does not establish its empirical reliability.

## Next admission gate

A stronger validation requires lawfully provided original bytes, matching cryptographic digest, independently documented attribution and analysis in an isolated environment. Any later analysis must distinguish a functioning cheat from a loader, spoofer, malware lure or harmless file with a similar name.
