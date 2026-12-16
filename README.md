# BNQQ Integrity Scanner

Read-only Windows integrity triage for authorized support, QA and anti-cheat research.

The scanner collects evidence instead of making accusations: running processes, loaded drivers, startup entries, services, Authenticode status and optional SHA-256 hashes. Results are written to a timestamped JSON report so a reviewer can reproduce and explain every finding.

## Usage

Open PowerShell as Administrator when driver or service visibility is required:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.Scan-BnqqIntegrity.ps1 -OutputPath .eports
```

Optional hash allowlist:

```powershell
.Scan-BnqqIntegrity.ps1 -AllowList .configallowlist.json -OutputPath .eports
```

The tool never kills processes, deletes files, changes registry values, bypasses protections, or contacts a game server. It is intended for machines you own or are authorized to inspect.

## Design

- Evidence-first collection with explicit source and timestamp.
- Conservative severity: unknown is not malicious.
- Signature and path context are reported separately.
- Hashing is opt-in because it can be expensive on large files.
- Synthetic fixtures are used for tests; no proprietary game signatures are included.
