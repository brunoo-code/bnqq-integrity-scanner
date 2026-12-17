# Research sample access review

Reviewed 2026-12-17. Only public text and metadata pages were consulted. No archive, executable, dump or driver was downloaded; no cheat service or command-and-control endpoint was contacted.

## Existing FiveM indicators

The two Susano hashes remain attributed to the [Clubhouse AC report](https://clubhouseac.com/research/susano-setup-exe):

- 65922561c8304fadf5d01c50ca7375f9b2b8afbd2aebac4202657b930d214558
- 4c43f0b310b960623002a60d53f5462fc8595b95c0004adae3118f5edfecea8f

Its "Detection kit" section publishes rule text and describes a server-side evidence pipeline. The public article did not expose a research sample archive or a ZIP link. A detection kit is not a binary corpus. The service URLs described elsewhere in the article are operator infrastructure, not an authorized researcher distribution route.

Direct MalwareBazaar metadata pages for these two identities were inaccessible through the research browser. This does not establish that either hash is absent from the repository. No authenticated metadata query was available, so availability remains unknown.

## Legitimate acquisition routes

| Provider | Documented access | Current boundary |
| --- | --- | --- |
| [MalwareBazaar Community API](https://bazaar.abuse.ch/api/) | Personal Auth-Key; hash lookup and sample retrieval; documented download quotas | A researcher account/key and confirmation that the exact sample exists are needed. Merely finding a similarly named file is insufficient. |
| [VirusTotal file download API](https://docs.virustotal.com/reference/files-download) | API key with premium download privileges | A normal public metadata page does not grant binary download rights. No download-capable credential was supplied. |
| Original analyst's sample-sharing agreement | Request permitted research access from the analyst who published the exact hash | No agreement or sample archive was provided. No messages were sent. |

An authorized analyst should retrieve only exact identities into a provisioned disposable analysis guest, verify SHA-256 there, preserve source/access metadata and keep samples out of public releases. Provider availability and a matching hash establish identity, not that a cheat works against a current game.

## Valorant candidate rejection

Public repository entries named VALORANT-Zoid.exe and Valorant Trigger.exe were found, but [MalwareBazaar identifies them as Gozi](https://bazaar.abuse.ch/sample/5eefd3f6b7fb3f61b7ef5dae0a37f254b3739c98b2cdf1a8337836f304e33760/) and [SilentNet](https://bazaar.abuse.ch/sample/7c421556d7798939bfdd5cf2cc5bd7b441224cfcd85b8f06858587a0f3e22871/), respectively. These are not evidence of functioning Valorant cheat payloads. Neither was acquired or admitted to the cheat feed.

The [Phase.uno report](https://clubhouseac.com/research/phase-uno-cheat-suite) associates a loader with multiple games but states that only the FiveM-specific payload was recovered. It provides no independently validated functioning Valorant payload for this project.

## Unresolved requirements

1. Administrator access to create and verify the isolated Windows guest.
2. A provider account with appropriate sample access or an analyst-provided authorized archive.
3. Independent labels for the actual bytes, including game and sample version.
4. Separate benign controls and a record of which samples were evaluated versus inaccessible.

Current result: no independently acquired FiveM or functioning Valorant cheat sample. Neither an inaccessible page nor a malware filename should be converted into a positive validation result.
