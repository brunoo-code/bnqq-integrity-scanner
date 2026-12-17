# Isolation boundary for sample validation

## Required state before acquiring suspicious binaries

Use a new disposable VM, separate from the gaming/release-QA VMs. A blank VM definition is only prepared infrastructure: it is not a usable analysis operating system. Preserve existing VMs, host security settings and unrelated disks.

- Generation 2; two vCPUs; at least 4 GiB guest memory.
- For Windows 11: at least 64 GB virtual disk capacity, Secure Boot and vTPM. A dynamically expanding disk starts small but can exhaust its host volume. Keep an explicit host-space reserve and account for OS, checkpoints and sample/report growth.
- Zero virtual NICs. New-VM creates an adapter even when no switch is selected, so an unconnected adapter is not the strongest intended state.
- Dedicated VHDX files under the new VM directory. No physical-disk passthrough, shared host VHD, production differencing-disk parent, DDA device or GPU partition.
- Guest Service Interface disabled; no shared folders, drives, clipboard, drag/drop or enhanced-session RDP. Use Basic Session only, with guest Remote Desktop disabled. Do not change host-wide enhanced-session settings just to isolate one VM.
- No account reuse, game credentials, browser login, personal data or host administrative credentials inside the guest.
- Build a clean OS baseline from official installation media, patch it before sample acquisition, then disconnect networking and record the baseline/checkpoint identity.

PowerShell Direct can transfer selected scanner files and text/JSON reports without networking. It still creates a host/guest management channel requiring guest credentials; close sessions after use. Do not execute arbitrary commands supplied by a sample or import a guest PowerShell module into the host.

## Read-only verification

Run these checks with Hyper-V administrative access, targeting only the newly created VM. Access denied is an unknown state, never a successful isolation result.

    $vm = Get-VM -Name 'BNQQ-Trace-Isolated-01' -ErrorAction Stop
    $vm | Select-Object Name, State, Generation, Path
    @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count
    Get-VMHardDiskDrive -VM $vm -ErrorAction Stop |
        Select-Object Path, DiskNumber, ControllerType
    Get-VMIntegrationService -VM $vm -ErrorAction Stop |
        Select-Object Name, Enabled
    Get-VMFirmware -VM $vm -ErrorAction Stop |
        Select-Object SecureBoot, SecureBootTemplate
    Get-VMSecurity -VM $vm -ErrorAction Stop |
        Select-Object TpmEnabled

The NIC count must equal zero. Each disk must be a dedicated .vhdx file with a nonempty Path under the isolated VM directory; a physical DiskNumber attachment or an unexpected disk path blocks acquisition. If available, both Get-VMAssignableDevice -VM $vm and Get-VMGpuPartitionAdapter -VM $vm must return zero entries. A missing command or denied query must be recorded as unsupported/unknown, not as a verified zero.

## Validation scope

Inspect file headers, hashes and strings without launching the sample. A matching publisher hash validates byte identity; it does not independently prove cheat functionality or a player's use. Retain acquisition URL, permission, expected hash, computed hash, acquisition time, sample form and source attribution. Keep suspicious samples and private reports outside the public source/release directory.

A VM reduces exposure; it does not provide an absolute guarantee against hypervisor escape or a compromised host. Kernel drivers, DMA hardware, anti-VM behavior and working game-cheat efficacy are outside static-file validation. Do not weaken host security or install suspect drivers to make a sample run.

## Sources

- [Microsoft: New-VM default network adapter](https://learn.microsoft.com/en-us/powershell/module/hyper-v/new-vm)
- [Microsoft: enhanced-session resource sharing](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enhanced-session-mode)
- [Microsoft: integration services](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/manage/manage-hyper-v-integration-services)
- [Microsoft: PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct)
- [Microsoft: Windows 11 virtual-machine requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements)
- [Microsoft: assignable-device inventory](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmassignabledevice)
- [Microsoft: GPU-partition inventory](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmgpupartitionadapter)
