# Platform checks

The scanner should report, rather than silently change:

- UEFI/BIOS mode and Secure Boot state.
- TPM presence and readiness.
- VBS/HVCI and hypervisor state.
- Kernel DMA Protection and IOMMU-related device policy.
- Driver signature, publisher, version, path and SHA-256.
- PCI/Thunderbolt/USB devices capable of DMA and whether their drivers support remapping.

Microsoft documents Kernel DMA Protection as an IOMMU-backed memory isolation feature; it is enabled by supported firmware and virtualization/IOMMU configuration, not by a cosmetic registry tweak. FACEIT publicly describes the same class of defenses as a combination of TPM, Secure Boot, IOMMU/VBS, a kernel component and server-side validation.
