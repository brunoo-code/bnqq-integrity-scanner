# Isolated host preparation

Historical initial-provisioning record. The v0.4 Windows installation and static-source validation are recorded in GUEST-VALIDATION-v04.md.

Initialize-BnqqIsolation.ps1 requires administrator access and creates only a new, fixed-name BNQQ-Trace-Isolated-01 virtual machine. It refuses to modify an existing VM of that name or overwrite an existing disk. Existing gaming, driver and release-QA VMs are not used as sample targets.

The new VM has 4 GiB RAM, two vCPUs, a dedicated 64 GiB dynamic VHDX, generation 2 firmware, Secure Boot and local vTPM. The default NIC is removed and all integration services are disabled. The VM is left off.

The actual provisioning run succeeded. No guest OS was installed. Its private host report stays under LocalAppData, outside this repository.

Test-BnqqIsolation.ps1 reviews that report and returns shell_created_not_ready. It never authorizes sample import solely from offline JSON. Guest installation from verified official media, patching, hardening, a clean baseline and live boundary checks remain required.

There is no official media hash or authorized sample-provider credential in this project. Personalized ISO files and existing VM names do not establish an independently clean baseline. Do not attach unknown sample binaries to the blank VM or weaken host security.

## Commands

    .\Initialize-BnqqIsolation.ps1 -Mode Inventory
    .\Initialize-BnqqIsolation.ps1 -Mode Provision
    .\Test-BnqqIsolation.ps1 -ReportPath "$env:LOCALAPPDATA\BNQQ\Isolation\host-status.json"

Provision is a one-time action. Inventory is read-only. The report and admission review are evidence, not cryptographic host attestation.
