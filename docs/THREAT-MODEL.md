# BNQQ Anti-Cheat Integrity Threat Model

## Scope

This project detects evidence of unauthorized software on a Windows machine owned by the operator. It is not a game cheat, bypass, injector, or kernel exploit. A finding is a lead for review, never an automatic ban.

## Threat classes

1. User-mode tampering: injected modules, unsigned or unexpected DLLs, overlays, suspicious process ancestry and cross-process access.
2. Kernel persistence: services and drivers that start early, have invalid signatures, unusual paths, mismatched metadata or weak file ACLs.
3. Signed-driver abuse: a valid certificate does not prove that the binary, version, path or configuration is appropriate. The scanner correlates signer, publisher, hash, service and device metadata.
4. DMA-capable hardware: an external device may bypass ordinary process enumeration. The scanner records platform security state and PCI/USB inventory; it cannot prove memory activity from user mode.
5. Boot-chain tampering: Secure Boot, TPM measurements and VBS/HVCI must be attested by a trusted component. A local report alone is not a cryptographic attestation.

## What a real deployment needs

- A signed, narrowly scoped telemetry driver for kernel events, with a public threat model and no arbitrary memory read/write primitive.
- IOMMU/Kernel DMA Protection checks and a policy for incompatible external DMA devices.
- Server-side session attestation and behavioral evidence; client-only detection is inherently incomplete.
- Privacy minimization, retention limits, appealable findings and a false-positive review path.

## Safe rollout

inventory -> baseline -> explainable findings -> analyst review -> server correlation

The first release intentionally stays read-only. No process termination, file deletion, registry mutation or anti-cheat bypass is performed.
