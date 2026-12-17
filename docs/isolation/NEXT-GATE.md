# Remaining operational prerequisites

This records the pre-v0.4 preparation state. The guest OS is now installed; see GUEST-VALIDATION-v04.md. Suspicious-binary admission and current compiled-cheat efficacy remain unvalidated.

Observed preparation: new VM created, off, no NIC, integrations disabled; offline gate refuses sample import because the guest OS and clean baseline are not provisioned. Existing VMs were left intact.

Storage measured approximately 48 GiB free on C: and 12 GiB on D:. Provisioner reserves 30 GiB before creation; the small new dynamic disk does not mean a full guest and its checkpoints fit within that reserve. No old ISOs, user files or existing VMs were deleted to make room.

Official evaluation media is available from Microsoft's Evaluation Center:
https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise

Downloading media is not sample acquisition. A trusted OS installation, guest patching/hardening, clean baseline and live boundary verification still have to precede suspicious binary import.

The publicly reviewed FiveM sources did not provide the exact raw sample binaries. Current provider access requirements and rejected Valorant leads are documented in SAMPLE-ACCESS.md. No API key, private researcher download entitlement or analyst-supplied authorized corpus is configured. Do not put provider keys into source control or paste them into a public issue.

Progress beyond the current gate requires a verified guest image with adequate host-space reserve and an authorized source for actual sample bytes. Until then, no positive cheat binary validation can be claimed.
