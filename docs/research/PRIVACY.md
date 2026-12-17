# Local evidence and release privacy

BNQQ Trace stores its reports locally. Paths, process names, driver identities, device configuration and Code Integrity records may reveal private information. Review JSON and HTML before sharing them with a reviewer.

The collector has no BNQQ upload endpoint, hardware-account ban database or remote session service. The Windows certificate validator may contact trust services. Network research and upstream verification are separate developer tasks, not automatic player-data uploads.

The build copies an explicit distribution allowlist. It excludes reports, local test outputs and arbitrary files. A nonempty output directory with unexpected files causes a build failure instead of deletion or accidental packaging.

SHA256SUMS.txt records distributed file hashes. Verify-BnqqPackage.ps1 detects changed, missing, duplicate, unsafe-path and unexpected files. This is consistency checking: an attacker who replaces both files and manifest can replace the checksums too. It does not replace Authenticode signing or an independently trusted release digest.

The preview EXE is unsigned. Neither filename, metadata nor the manifest proves authorship.
