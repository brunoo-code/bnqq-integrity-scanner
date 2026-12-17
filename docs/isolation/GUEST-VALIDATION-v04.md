# Actual offline Windows source validation

Performed 2026-12-17.

## Windows preparation

The official Microsoft-hosted Enterprise LTSC evaluation ISO was downloaded, its 5,112,850,432-byte length and SHA-256 were verified against the reviewed corroborating metadata, then applied only to the newly created isolated VHDX. Windows completed OOBE as BNQQ-ISOLATED.

Live checks recorded no NIC, disabled integration services, Secure Boot and vTPM. RDP and resource redirection were disabled inside the guest; firewall profiles and Defender realtime protection were enabled. Temporary answer-file credentials were removed. PowerShell Direct sessions were closed after use. The guest was shut down cleanly and a cold checkpoint preserves the known static-validation state, including the licensed source files stored as text.

## Inputs and observed outputs

| Input identity | Stored form | Observed finding |
|---|---|---|
| seawalrus main.py, pinned public revision | .source.txt | ARTIFACT.AUTHOR_PUBLISHED_VALORANT_SOURCE |
| R3nz main.py, pinned public revision | .source.txt | ARTIFACT.AUTHOR_PUBLISHED_VALORANT_SOURCE |
| Published FiveM esp.cpp, pinned public revision | .source.txt | ARTIFACT.AUTHOR_PUBLISHED_FIVEM_SOURCE |
| Plain text negative control | .txt | No cheat/source identity match |
| Windows cmd.exe copied as data | .dat | No cheat/source identity match; PE camouflage heuristic is expected |

All three source SHA-256 identities were checked before transfer and again inside the guest. The scanner linked each finding to one stable inspected file. The two benign controls were also actually inspected. Three source identities matched; zero CHEAT.* findings occurred on the two controls. No source program was executed or compiled.

A separate host control run inspected five real signature-valid Windows files with all feeds enabled: zero CHEAT.* or historical source-identity matches. This small control set is not a population false-positive-rate measurement.

## Failure found and corrected

The first guest invocation could not run the scanner because the fresh guest's script policy was restricted. The management session now uses RemoteSigned at Process scope only. No host policy or persistent guest policy was changed for this correction.

## Limits

The guest's patch state is not verified offline. Admission of unknown binary samples remains blocked. The checkpoint is a known static-data state, not a fully patched malware execution environment. Historical source identification does not cover compiled derivatives, modified source, current game functionality, memory-only cheats, DMA or successful evasion.

Susano/Phase binary attribution remains source-reported; those exact binaries were not acquired. Private credentials, raw source files and guest reports are excluded from the GitHub repository and release.
