#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet('Inventory','Provision')][string]$Mode='Inventory',
    [string]$OutputPath=(Join-Path $env:LOCALAPPDATA 'BNQQ\Isolation\host-status.json')
)
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop
$root=Join-Path $env:LOCALAPPDATA 'BNQQ\Isolation'
$vmName='BNQQ-Trace-Isolated-01'
$created=$false
$issue=$null
try {
    if($Mode -eq 'Provision'){
        if(Get-VM -Name $vmName -ErrorAction SilentlyContinue){throw 'This VM name already exists. Existing VMs are never changed by this provisioner.'}
        $free=(Get-PSDrive -Name ([IO.Path]::GetPathRoot($root).Substring(0,1))).Free
        if($free -lt 30GB){throw 'At least 30 GiB of host free space is required before provisioning.'}
        $disk=Join-Path $root 'BNQQ-Trace-Isolated-01\isolated.vhdx'
        if(Test-Path -LiteralPath $disk){throw 'Disk target already exists; refusing to overwrite'}
        New-Item -ItemType Directory -Force -Path (Split-Path $disk -Parent) | Out-Null
        $vm=New-VM -Name $vmName -Generation 2 -MemoryStartupBytes 4GB -NoVHD -Path $root
        $created=$true
        # A VM without SwitchName still has a NIC. Remove the NIC entirely.
        Get-VMNetworkAdapter -VMName $vmName | Remove-VMNetworkAdapter -Confirm:$false
        New-VHD -Path $disk -SizeBytes 64GB -Dynamic | Out-Null
        Add-VMHardDiskDrive -VMName $vmName -Path $disk
        Set-VMProcessor -VMName $vmName -Count 2
        Set-VM -Name $vmName -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -AutomaticCheckpointsEnabled $false
        foreach($service in Get-VMIntegrationService -VMName $vmName){
            Disable-VMIntegrationService -VMName $vmName -Name $service.Name
        }
        Set-VMFirmware -VMName $vmName -EnableSecureBoot On
        Set-VMKeyProtector -VMName $vmName -NewLocalKeyProtector
        Enable-VMTPM -VMName $vmName
        if(@(Get-VMNetworkAdapter -VMName $vmName).Count -ne 0){throw 'Isolation check failed: network adapter remains'}
        # Leave the blank VM off. It is not a sample-analysis environment yet.
    }
} catch { $issue=$_.Exception.Message }
$target=Get-VM -Name $vmName -ErrorAction SilentlyContinue
$report=[ordered]@{
    schema='bnqq.isolation.v1';generated_utc=[DateTime]::UtcNow.ToString('o')
    mode=$Mode;vm_created=$created;error=$issue
    inventory=@(Get-VM | Select-Object Name,State,Generation)
    target=if($target){
        [ordered]@{
            name=$target.Name;id=[string]$target.Id;state=[string]$target.State
            network_adapters=@(Get-VMNetworkAdapter -VMName $vmName).Count
            integration_services=@(Get-VMIntegrationService -VMName $vmName|Select-Object Name,Enabled)
            disks=@(Get-VMHardDiskDrive -VMName $vmName|Select-Object Path,DiskNumber)
            phase=if($created){'blank_guest_unprovisioned'}else{'guest_state_unverified'};sample_import_allowed=$false
        }
    }else{$null}
    limitations=@('Blank VM has no guest OS and is not ready for sample import.','Use basic console only; enhanced RDP sessions can share clipboard and drives.','No untrusted binary is fetched, transferred or executed by this script.','Host Hyper-V patching and guest hardening must be verified before sample use.','A dynamic 64 GiB disk can consume host storage; monitor the host free-space reserve.')
}
New-Item -ItemType Directory -Force -Path (Split-Path ([IO.Path]::GetFullPath($OutputPath)) -Parent)|Out-Null
$report|ConvertTo-Json -Depth 12|Set-Content -LiteralPath $OutputPath -Encoding UTF8
$OutputPath
if($issue){throw $issue}
